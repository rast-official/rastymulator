//! Process model: memory, module loader, PEB/TEB/KUSER, threads, run loop, nested guest calls.
use crate::pe::{self, Pe};
use icicle_vm::cpu::mem::{perm, Mapping};
use icicle_vm::cpu::ExceptionCode;
use icicle_vm::cpu::ValueSource;
use icicle_vm::{Vm, VmExit};
use pcode::VarNode;
use std::collections::{BTreeMap, HashMap};
use std::io::Write;

pub const TRAP_NESTED: u64 = 0x7fd0_0000; // non-exec: return address of host-initiated calls
pub const TRAP_THREAD: u64 = 0x7fd0_0010; // non-exec: return address of thread start routines
pub const TRAP_WOW64: u64 = 0x7fd0_0020; // non-exec: x86 TEB.WOW32Reserved, the target of `call fs:[0xc0]` syscalls
pub const KUSER: u64 = 0x7ffe_0000;
pub const PEB: u64 = 0x7ffd_0000;
pub const PEB64: u64 = 0x7ffc_0000; // WOW64 process: the 64-bit PEB (32-bit one at PEB)
pub const TEB0: u64 = 0x7fe0_0000; // TEB i at TEB0 + i*0x2000
pub const MISC: u64 = 0x7f00_0000; // bump region for loader/env structures
pub const MISC_SIZE: u64 = 0x80_0000;
pub const DLL_ZONE: u64 = 0x7ff8_0000_0000;
pub static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false); // set by Ctrl-C
pub const SLICE: u64 = 2_000_000;
pub const RWX: u8 = perm::READ | perm::WRITE | perm::EXEC;
pub const RW: u8 = perm::READ | perm::WRITE;

/// DLLs whose real code runs inside the emulator (pure user-mode runtimes). Everything else from
/// System32 is mapped as data only and its exports are served by Rust handlers.
pub const REAL_DLLS: &[&str] = &[
    "ucrtbase.dll", "vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "msvcp140_1.dll",
    "msvcp140_2.dll", "msvcp140_atomic_wait.dll", "msvcp140_codecvt_ids.dll", "concrt140.dll",
    "vcomp140.dll", "msvcrt.dll", "msvcp_win.dll",
    // .NET Framework: the shim and the runtime's private CRTs (clr/clrjit/mscoreei load from the
    // framework directory by full path and are real code too, see load_dll_from).
    "mscoree.dll", "ucrtbase_clr0400.dll", "vcruntime140_clr0400.dll", "vcruntime140_1_clr0400.dll",
];

pub struct Module {
    pub name: String, // lowercase base name
    pub path: String,
    pub base: u64,
    pub size: u64,
    pub entry: u64,
    pub real: bool,
    pub exports: HashMap<String, (u32, Option<String>)>,
    pub ordinals: HashMap<u32, (u32, Option<String>)>,
    pub pdata: (u32, u32),
    pub ldr: u64,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum TState { Run, Done(u32), Suspended }

pub struct Thread {
    pub tid: u32,
    pub teb: u64,
    pub regs: Option<CpuRegs>,
    pub state: TState,
    pub fls: HashMap<u32, u64>,
    pub sleep_until: u64,
}

pub enum Obj {
    File { path: String, pos: u64, write: bool, dir: bool },
    Thread(usize),
    Process(u32),
    Event { set: bool, manual: bool, name: String },
    Mutex { name: String },
    Key(String),
    Socket { peer: String },
    Net { kind: &'static str, info: String },
    Snapshot { kind: u32, pos: usize },
    Find { items: Vec<String>, pos: usize },
    Section { file: u64, image: bool, size: u64 },
    Other(String),
}

/// The icicle VM. Built up front for `--cpu icicle`; under xbt only if something touches it
/// (building compiles the SLEIGH spec: ~10% of a short run, again for every child process).
pub struct LazyVm(Option<Vm>);
impl std::ops::Deref for LazyVm {
    type Target = Vm;
    fn deref(&self) -> &Vm { self.0.as_ref().expect("icicle VM read before it was built") }
}
impl std::ops::DerefMut for LazyVm {
    fn deref_mut(&mut self) -> &mut Vm { self.0.get_or_insert_with(build_vm) }
}
fn build_vm() -> Vm {
    // 32-bit guests run on the x86-64 spec in compatibility mode (CS 0x23), so far jumps to 0x33 work.
    let mut vm = icicle_vm::build(&icicle_vm::cpu::Config { triple: "x86_64-none".parse().unwrap(), enable_jit: std::env::var_os("WINEMU_INTERP").is_none(), ..Default::default() }).unwrap();
    vm.cpu.mem.detect_self_modifying_code = true;
    vm.cpu.mem.set_capacity(1 << 19); // physical pages (4 KiB): guest memory capped at 2 GiB
    vm
}

pub struct Regs { pub gpr: [VarNode; 16], pub rip: VarNode, pub gs: VarNode, pub fs: VarNode, pub cs: VarNode, pub xmm: [VarNode; 16], pub mxcsr: Option<VarNode> }
pub const GPR: [&str; 16] = ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"];
/// Register names in 32-bit mode (log output).
pub const GPR32: [&str; 16] = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI", "DR0", "DR1", "DR2", "DR3", "DR4", "DR5", "DR6", "DR7"];
pub const RAX: usize = 0; pub const RCX: usize = 1; pub const RDX: usize = 2; pub const RSP: usize = 4;
pub const R8: usize = 8; pub const R9: usize = 9;

#[derive(Default)]
pub struct Iocs {
    pub hosts: Vec<String>,
    pub urls: Vec<String>,
    pub endpoints: Vec<String>,
    pub http: Vec<String>,
    pub sent: Vec<String>,
    pub user_agents: Vec<String>,
    pub processes: Vec<String>,
    pub files_written: Vec<String>,
    pub registry_writes: Vec<String>,
    pub mutexes: Vec<String>,
    pub drivers: Vec<String>,
    pub notes: Vec<String>,
    pub console: String,
    /// Host of the most recent HTTP(S) request the fake peer answered.
    pub last_net_host: String,
}

pub enum Stop { Returned, Exit, Aborted }

/// Saved guest register file (thread switch, host-initiated calls).
pub enum CpuRegs { Ic(icicle_vm::cpu::Regs), X(Box<XRegs>) }
pub struct XRegs { gpr: [u64; 16], rip: u64, rflags: u64, gs: u64, fs: u64, cs: u64, vec: Vec<u8> }

/// `--cpu xbt`: run guest code through the xbt translator instead of icicle.
pub static USE_XBT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Forces periodic exits from linked translated code (thread slices, budget, Ctrl-C, progress).
pub struct XbtWatch { quit: std::sync::Arc<std::sync::atomic::AtomicBool>, h: Option<std::thread::JoinHandle<()>> }
impl XbtWatch {
    fn start(h: xbt::StopHandle) -> XbtWatch {
        let quit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let q = quit.clone();
        let h = std::thread::spawn(move || while !q.load(std::sync::atomic::Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(20));
            h.stop();
        });
        XbtWatch { quit, h: Some(h) }
    }
}
impl Drop for XbtWatch {
    fn drop(&mut self) { self.quit.store(true, std::sync::atomic::Ordering::Relaxed); if let Some(h) = self.h.take() { let _ = h.join(); } }
}

/// WINEMU_TRACE=1: lockstep trace for diffing backends. A line (pc, register hash) every
/// WINEMU_TRACE_EVERY instructions, full registers for WINEMU_TRACE_FROM..WINEMU_TRACE_TO.
/// Repeats of the same pc (rep iterations) count once.
pub struct Tracer { out: std::io::BufWriter<std::fs::File>, every: u64, from: u64, to: u64, n: u64, last_pc: u64 }

pub struct Emu {
    /// The code being served is 32-bit: x86 calling convention and struct layouts. In a WOW64
    /// process it follows CS (0x33 = heaven's-gate 64-bit code), see `sync_mode`.
    pub x86: bool,
    /// 32-bit (PE32) process: WOW64 layout, TEB32 at FS, TEB64 at GS, 64-bit ntdll beside the 32-bit one.
    pub wow64: bool,
    /// The exe is a .NET assembly: started through mscoree like the Windows loader does.
    pub dotnet: bool,
    /// Initial TLS is set up: later static-TLS modules extend every thread's TLS array.
    pub tls_live: bool,
    /// x86: bytes each trapped export pops on return (stdcall), found from its code.
    pub argbytes: HashMap<u64, u64>,
    /// Trap address of the API being handled (for handlers that return themselves).
    pub cur_stub: u64,
    pub tracer: Option<Tracer>,
    pub tsc_calls: u64,
    /// Declared before `xbt` so the watchdog thread is joined before the engine is freed.
    pub xbt_watch: Option<XbtWatch>,
    pub xbt: Option<Box<xbt::Engine>>,
    pub vm: LazyVm,
    pub r: Regs,
    pub regions: BTreeMap<u64, (u64, u32, String)>, // base -> (size, win protect, tag)
    pub modules: Vec<Module>,
    pub by_name: HashMap<String, usize>,
    pub rev: HashMap<u64, (usize, String)>,
    pub stubs: HashMap<String, u64>,
    pub stub_next: u64,
    pub init_order: Vec<usize>,
    pub tls_templates: Vec<(u32, Vec<u8>, u64)>, // (index, template, zero fill)
    pub threads: Vec<Thread>,
    pub cur: usize,
    pub handles: HashMap<u64, Obj>,
    pub next_handle: u64,
    pub heap_free: HashMap<u64, Vec<u64>>,
    pub heap_sizes: HashMap<u64, u64>,
    pub heap_cur: u64,
    pub heap_end: u64,
    /// HeapCreate(HEAP_CREATE_ENABLE_EXECUTE) heaps and the blocks they handed out (executable chunks).
    pub exec_heaps: std::collections::HashSet<u64>,
    pub xheap_blocks: std::collections::HashSet<u64>,
    pub xheap: (u64, u64),
    pub misc_next: u64,
    pub vfs: HashMap<String, Vec<u8>>,
    pub reg: HashMap<String, (u32, Vec<u8>)>,
    pub iocs: Iocs,
    pub log: std::io::BufWriter<std::fs::File>,
    pub out_dir: String,
    pub verbose: bool,
    pub clock_ms: u64,
    pub start_filetime: u64,
    pub depth: usize,
    pub abort_to: Option<usize>,
    pub dispatch_depths: Vec<usize>,
    /// CONTEXT of each active exception dispatch (where its unwind continues past the handlers).
    pub dispatch_ctxs: Vec<u64>,
    pub veh: Vec<u64>,
    pub unhandled_filter: u64,
    pub exit_code: Option<u32>,
    pub max_insn: u64,
    pub exe: usize,
    pub exe_path: String,
    pub sample_dir: String,
    pub cmdline_a: u64,
    pub cmdline_w: u64,
    pub env_w: u64,
    pub env_a: u64,
    pub api_count: u64,
    /// Host time per API (includes guest callbacks run from inside the handler).
    pub api_ns: HashMap<String, u64>,
    /// Wall time inside xbt run()/step() (guest code + translation).
    pub xbt_ns: u64,
    pub load_ns: u64,
    pub api_hist: HashMap<String, u64>,
    pub unimpl: BTreeMap<String, u64>,
    pub last_api: String,
    pub sysdir: String,
    pub apiset: Vec<(String, String, Vec<(String, String)>)>, // (prefix, default host, [(importer, host)])
    pub fake_ips: HashMap<String, u32>,
    pub smc_pending: bool,
    pub tls_next: u32,
    pub fls_next: u32,
    pub atom: u32,
    pub nested_guard: u64,
    pub dyn_tables: Vec<(u64, u64, u64)>,
    /// RtlInstallFunctionTableCallback: (table id, base, length, callback, context).
    pub fn_callbacks: Vec<(u64, u64, u64, u64, u64)>,
    pub syscalls: HashMap<u32, String>,
    pub log_all: bool,
    pub snap_at: u64,
    pub tf_pending: bool,
    pub com_vt: HashMap<&'static str, u64>, // fake COM vtable per interface
    pub pending_call: Option<(u64, Vec<u64>)>,
    pub map_buf: u64,
    pub progress: (std::time::Instant, std::time::Instant), // (start, last print)
    pub exc_last: (u32, u64, u64, u32), // (code, pc, icount, repeat count)
    pub env: Vec<(String, String)>,
    pub cmdline: String,
    pub dll_dirs: Vec<String>, // lowercase virtual dirs searched for dropped DLLs
    pub runs: Vec<serde_json::Value>, // one record per emulated process, shared with children
    pub vdirs: std::collections::HashSet<String>, // directories made by the sample (lowercase, no trailing slash)
    pub child_exit: HashMap<u32, u32>,
    pub peers: HashMap<u64, crate::api::peer::Peer>, // socket handle -> fake remote end // pid -> exit code of emulated children
}

/// A process the sample spawned from an image it can see; emulated after the parent exits.
#[derive(Clone)]
pub struct Child { pub path: String, pub cmd: String, pub env: Vec<(String, String)>, pub data: Vec<u8> }

pub const DEFAULT_ENV: &[(&str, &str)] = &[("ALLUSERSPROFILE", "C:\\ProgramData"), ("APPDATA", "C:\\Users\\Admin\\AppData\\Roaming"), ("COMPUTERNAME", "DESKTOP-7Q3K2LM"),
    ("ComSpec", "C:\\Windows\\system32\\cmd.exe"), ("HOMEDRIVE", "C:"), ("HOMEPATH", "\\Users\\Admin"), ("LOCALAPPDATA", "C:\\Users\\Admin\\AppData\\Local"),
    ("NUMBER_OF_PROCESSORS", "4"), ("OS", "Windows_NT"), ("Path", "C:\\Windows\\system32;C:\\Windows"), ("PROCESSOR_ARCHITECTURE", "AMD64"),
    ("ProgramData", "C:\\ProgramData"), ("ProgramFiles", "C:\\Program Files"), ("ProgramFiles(x86)", "C:\\Program Files (x86)"),
    ("PUBLIC", "C:\\Users\\Public"), ("SystemDrive", "C:"), ("SystemRoot", "C:\\Windows"), ("TEMP", "C:\\Users\\Admin\\AppData\\Local\\Temp"),
    ("TMP", "C:\\Users\\Admin\\AppData\\Local\\Temp"), ("USERDOMAIN", "DESKTOP-7Q3K2LM"), ("USERNAME", "Admin"), ("USERPROFILE", "C:\\Users\\Admin"), ("windir", "C:\\Windows")];

impl Emu {
    pub fn new(out_dir: &str, max_insn: u64, verbose: bool, x86: bool) -> Emu {
        let use_xbt = USE_XBT.load(std::sync::atomic::Ordering::Relaxed);
        let vm = LazyVm((!use_xbt).then(build_vm));
        // Register varnodes are only read on the icicle path (xbt keeps registers in its Ctx).
        let r = match &vm.0 {
            Some(vm) => {
                let s = &vm.cpu.arch.sleigh;
                let v = |n: &str| s.get_varnode(n).unwrap_or_else(|| panic!("reg {n}"));
                Regs { gpr: GPR.map(v), rip: v("RIP"), gs: v("GS_OFFSET"), fs: v("FS_OFFSET"), cs: v("CS"),
                    xmm: std::array::from_fn(|i| v(&format!("XMM{i}"))), mxcsr: s.get_varnode("MXCSR") }
            }
            None => Regs { gpr: [VarNode::NONE; 16], rip: VarNode::NONE, gs: VarNode::NONE, fs: VarNode::NONE, cs: VarNode::NONE, xmm: [VarNode::NONE; 16], mxcsr: None },
        };
        std::fs::create_dir_all(format!("{out_dir}/files")).unwrap();
        let log = std::io::BufWriter::new(std::fs::File::create(format!("{out_dir}/api.log")).unwrap());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
        let xbt = use_xbt.then(|| xbt::Engine::new().expect("xbt: cannot reserve the guest address space"));
        let xbt_watch = xbt.as_ref().map(|x| XbtWatch::start(x.stop_handle()));
        let num = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.replace('_', "").parse().ok()).unwrap_or(d);
        let tracer = std::env::var_os("WINEMU_TRACE").map(|_| Tracer {
            out: std::io::BufWriter::new(std::fs::File::create(format!("{out_dir}/trace.txt")).unwrap()),
            every: num("WINEMU_TRACE_EVERY", 100_000), from: num("WINEMU_TRACE_FROM", u64::MAX), to: num("WINEMU_TRACE_TO", 0), n: 0, last_pc: u64::MAX,
        });
        Emu {
            x86, wow64: x86, dotnet: false, tls_live: false, argbytes: HashMap::new(), cur_stub: 0, tracer, tsc_calls: 0, xbt_watch, xbt, vm, r, regions: BTreeMap::new(), modules: vec![], by_name: HashMap::new(), rev: HashMap::new(),
            stubs: HashMap::new(), stub_next: 0x7fc0_0000, init_order: vec![], tls_templates: vec![], threads: vec![], cur: 0,
            handles: HashMap::new(), next_handle: 0x100, heap_free: HashMap::new(), heap_sizes: HashMap::new(),
            heap_cur: 0, heap_end: 0, exec_heaps: Default::default(), xheap_blocks: Default::default(), xheap: (0, 0), misc_next: MISC, vfs: HashMap::new(), reg: HashMap::new(), iocs: Iocs::default(),
            log, out_dir: out_dir.into(), verbose, clock_ms: 0,
            start_filetime: now.as_secs() * 10_000_000 + 116_444_736_000_000_000,
            depth: 0, abort_to: None, dispatch_depths: vec![], dispatch_ctxs: vec![], veh: vec![], unhandled_filter: 0, exit_code: None,
            max_insn, exe: 0, exe_path: String::new(), sample_dir: String::new(), cmdline_a: 0, cmdline_w: 0, env_w: 0, env_a: 0,
            api_count: 0, api_ns: HashMap::new(), xbt_ns: 0, load_ns: 0, api_hist: HashMap::new(), unimpl: BTreeMap::new(), last_api: String::new(),
            // WOW64: a 32-bit process's System32 is the host's SysWOW64.
            sysdir: std::env::var("SystemRoot").unwrap_or("C:\\Windows".into()) + if x86 { "\\SysWOW64" } else { "\\System32" },
            apiset: vec![], fake_ips: HashMap::new(), smc_pending: false, tls_next: 0, fls_next: 1, atom: 0xc000, nested_guard: 0, dyn_tables: vec![], fn_callbacks: vec![], syscalls: HashMap::new(), log_all: std::env::var_os("WINEMU_LOGALL").is_some(), tf_pending: false, com_vt: HashMap::new(), pending_call: None, map_buf: 0, progress: (std::time::Instant::now(), std::time::Instant::now()), exc_last: (0, 0, 0, 0), env: vec![], cmdline: String::new(), dll_dirs: vec![], runs: vec![], vdirs: Default::default(), child_exit: HashMap::new(), peers: HashMap::new(), snap_at: std::env::var("WINEMU_SNAP_API").ok().and_then(|v| v.parse().ok()).unwrap_or(u64::MAX),
        }
    }

    // ---------------------------------------------------------------- registers
    pub fn g(&mut self, i: usize) -> u64 { let v = match &mut self.xbt { Some(x) => x.ctx().gpr[i], None => self.vm.cpu.read_reg(self.r.gpr[i]) }; if self.x86 { v & 0xffff_ffff } else { v } }
    pub fn sg(&mut self, i: usize, v: u64) { let v = if self.x86 { v & 0xffff_ffff } else { v }; match &mut self.xbt { Some(x) => x.ctx().gpr[i] = v, None => self.vm.cpu.write_reg(self.r.gpr[i], v) } }
    pub fn pc(&mut self) -> u64 { let v = match &mut self.xbt { Some(x) => x.ctx().rip, None => self.vm.cpu.read_pc() }; if self.x86 { v & 0xffff_ffff } else { v } }
    pub fn set_pc(&mut self, v: u64) { let v = if self.x86 { v & 0xffff_ffff } else { v }; match &mut self.xbt { Some(x) => x.ctx().rip = v, None => self.vm.cpu.write_pc(v) } }
    /// Code segment selector: 0x23 = 32-bit compatibility mode, 0x33 = 64-bit.
    pub fn cs(&mut self) -> u16 { match &mut self.xbt { Some(x) => x.ctx().cs as u16, None => self.vm.cpu.read_reg(self.r.cs) as u16 } }
    pub fn set_cs(&mut self, v: u16) { match &mut self.xbt { Some(x) => x.ctx().cs = v as u64, None => self.vm.cpu.write_reg(self.r.cs, v as u64) } }
    pub fn set_fs_base(&mut self, v: u64) { match &mut self.xbt { Some(x) => x.ctx().fs_base = v, None => self.vm.cpu.write_reg(self.r.fs, v) } }
    /// WOW64: serve the caller in the mode its code runs in (heaven's gate = 64-bit code in a 32-bit process).
    pub fn sync_mode(&mut self) { if self.wow64 { self.x86 = self.cs() != 0x33; } }
    pub fn eflags(&mut self) -> u32 { match &mut self.xbt { Some(x) => x.ctx().rflags as u32 | if self.tf_pending { 0x100 } else { 0 }, None => icicle_vm::x86::eflags(&self.vm.cpu) } }
    pub fn set_eflags(&mut self, v: u32) {
        match &mut self.xbt {
            // Translated code never runs with TF set: single-stepping is emulated (tf_pending).
            Some(x) => { x.ctx().rflags = (v & !0x100 & !0x4_0000) as u64 | 2; self.tf_pending = v & 0x100 != 0; }
            None => icicle_vm::x86::set_eflags(&mut self.vm.cpu, v),
        }
    }
    pub fn gs_base(&mut self) -> u64 { match &mut self.xbt { Some(x) => x.ctx().gs_base, None => self.vm.cpu.read_reg(self.r.gs) } }
    pub fn set_gs_base(&mut self, v: u64) { match &mut self.xbt { Some(x) => x.ctx().gs_base = v, None => self.vm.cpu.write_reg(self.r.gs, v) } }
    pub fn xmm(&mut self, i: usize) -> u128 { match &self.xbt { Some(x) => x.xmm(i), None => self.vm.cpu.read_var::<u128>(self.r.xmm[i]) } }
    pub fn set_xmm(&mut self, i: usize, v: u128) { match &mut self.xbt { Some(x) => x.set_xmm(i, v), None => self.vm.cpu.write_reg_u128(self.r.xmm[i], v) } }
    pub fn mxcsr(&mut self) -> u32 { match &self.xbt { Some(x) => x.mxcsr(), None => self.r.mxcsr.map_or(0x1f80, |m| self.vm.cpu.read_reg(m) as u32) } }
    pub fn set_mxcsr(&mut self, v: u32) { match &mut self.xbt { Some(x) => x.set_mxcsr(v), None => if let Some(m) = self.r.mxcsr { self.vm.cpu.write_reg(m, v as u64) } } }
    pub fn icount(&mut self) -> u64 { match &mut self.xbt { Some(x) => x.ctx().icount, None => self.vm.cpu.icount } }
    pub fn save_regs(&mut self) -> CpuRegs {
        match &mut self.xbt {
            Some(x) => { let v = x.vec_state(); let c = x.ctx(); CpuRegs::X(Box::new(XRegs { gpr: c.gpr, rip: c.rip, rflags: c.rflags, gs: c.gs_base, fs: c.fs_base, cs: c.cs, vec: v })) }
            None => CpuRegs::Ic(self.vm.cpu.regs.clone()),
        }
    }
    pub fn restore_regs(&mut self, r: &CpuRegs) {
        match (&mut self.xbt, r) {
            (Some(x), CpuRegs::X(s)) => { x.set_vec_state(&s.vec); let c = x.ctx(); c.gpr = s.gpr; c.rip = s.rip; c.rflags = s.rflags; c.gs_base = s.gs; c.fs_base = s.fs; c.cs = s.cs; }
            (None, CpuRegs::Ic(s)) => { let n = self.vm.cpu.arch.sleigh.num_registers(); self.vm.cpu.regs.restore_from(s, n); let pc = self.pc(); self.set_pc(pc); }
            _ => unreachable!("register file from the other backend"),
        }
    }
    /// Disassembly (icicle) or raw bytes (xbt) at pc, for logs.
    pub fn here(&mut self) -> String {
        if self.xbt.is_none() { return icicle_vm::debug::current_disasm(&mut self.vm); }
        let pc = self.pc();
        self.read(pc, 16).map_or("??".into(), |b| b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" "))
    }
    /// Lowest address for images and high mappings (xbt keeps the guest below 4 GiB).
    // 0xA000_0000: clear of what the usual preferred bases (0x1_4000_0000 exe, 0x1_8000_0000 DLL) fold to.
    pub fn dll_zone(&self) -> u64 { if self.wow64 { 0x5000_0000 } else if self.low() { 0xA000_0000 } else { DLL_ZONE } }
    /// Guest kept below 4 GiB: xbt, or WINEMU_LOW=1 (icicle with the xbt layout, for diffing backends).
    pub fn low(&self) -> bool { self.xbt.is_some() || std::env::var_os("WINEMU_LOW").is_some() }
    pub fn arg(&mut self, i: usize) -> u64 {
        if self.x86 {
            // Stack args. Small negatives (-1 pseudo handles, INVALID_HANDLE_VALUE, -1 lengths) are
            // sign-extended so handlers compare them like the x64 values.
            let sp = self.g(RSP);
            let v = self.r32(sp + 4 + 4 * i as u64) as u64;
            return if v >= 0xffff_0000 { v | 0xffff_ffff_0000_0000 } else { v };
        }
        match i { 0 => self.g(RCX), 1 => self.g(RDX), 2 => self.g(R8), 3 => self.g(R9), _ => { let sp = self.g(RSP); self.r64(sp + 8 + 8 * i as u64) } }
    }
    pub fn push(&mut self, v: u64) { let n = self.ps(); let sp = self.g(RSP) - n; self.wp(sp, v); self.sg(RSP, sp); }
    pub fn pop(&mut self) -> u64 { let sp = self.g(RSP); let v = self.rp(sp); let n = self.ps(); self.sg(RSP, sp + n); v }
    /// Pointer size of the guest.
    pub fn ps(&self) -> u64 { if self.x86 { 4 } else { 8 } }
    /// Struct field offset: `o64` in the x64 layout, `o32` in the x86 one.
    pub fn o(&self, o64: u64, o32: u64) -> u64 { if self.x86 { o32 } else { o64 } }
    /// Pointer-sized read/write (pointers, HANDLE, SIZE_T, ULONG_PTR).
    pub fn rp(&mut self, a: u64) -> u64 { if self.x86 { self.r32(a) as u64 } else { self.r64(a) } }
    pub fn wp(&mut self, a: u64, v: u64) { if self.x86 { self.w32(a, v as u32) } else { self.w64(a, v) } }
    /// Return from a trapped API: pop the return address and, for x86 stdcall, the arguments.
    pub fn api_return(&mut self, v: u64, stub: u64) {
        self.sg(RAX, v);
        if self.x86 { self.sg(RDX, v >> 32); }
        let r = self.pop();
        if self.x86 { let n = crate::api::argbytes(self, stub); let sp = self.g(RSP); self.sg(RSP, sp + n); }
        self.set_pc(r);
    }

    // ---------------------------------------------------------------- memory
    pub fn read(&mut self, a: u64, n: usize) -> Option<Vec<u8>> {
        let mut b = vec![0u8; n];
        if let Some(x) = &self.xbt { return x.mem.read(a, &mut b).then_some(b); }
        self.vm.cpu.mem.read_bytes_large(a, &mut b, perm::NONE).ok().map(|_| b)
    }
    pub fn readable(&mut self, a: u64) -> bool {
        if let Some(x) = &self.xbt { return a >= 0x1000 && x.mem.mapped(a); }
        a >= 0x1000 && self.vm.cpu.mem.get_perm(a) & perm::MAP != 0
    }
    /// Set icicle-style permissions (perm::EXEC etc.) on mapped pages.
    pub fn protect(&mut self, a: u64, n: u64, p: u8) {
        if let Some(x) = &mut self.xbt { x.protect(a, n, xbt_perm(p)); return; }
        let _ = self.vm.cpu.mem.update_perm(a, n, p);
    }
    pub fn write(&mut self, a: u64, b: &[u8]) -> bool {
        if b.is_empty() { return true; }
        if let Some(x) = &mut self.xbt { return x.write(a, b); }
        if self.vm.cpu.mem.write_bytes_large(a, b, perm::NONE).is_ok() { return true; }
        // Writing over translated code: re-enable writes on the touched pages and drop the code cache.
        let (s, e) = (a & !0xfff, (a + b.len() as u64 + 0xfff) & !0xfff);
        let mut p = s;
        while p < e { if self.vm.cpu.mem.get_perm(p) & perm::MAP != 0 { let pr = self.page_perm(p); let _ = self.vm.cpu.mem.update_perm(p, 0x1000, pr); } p += 0x1000; }
        let ok = self.vm.cpu.mem.write_bytes_large(a, b, perm::NONE).is_ok();
        self.flush_code();
        ok
    }
    /// FlushInstructionCache: xbt drops only that range (base 0 = everything).
    pub fn flush_code_range(&mut self, a: u64, n: u64) {
        match &mut self.xbt { Some(x) if a != 0 => x.invalidate(a, n), _ => self.flush_code() }
    }
    pub fn flush_code(&mut self) {
        if let Some(x) = &mut self.xbt { x.flush(); return; }
        self.vm.code.flush_code();
        self.vm.jit.clear();
        let pc = self.pc();
        self.set_pc(pc);
    }
    pub fn page_perm(&self, a: u64) -> u8 {
        match self.region_of(a) { Some((_, _, prot)) => prot_to_perm(prot), None => RW }
    }
    pub fn r8(&mut self, a: u64) -> u8 { self.read(a, 1).map_or(0, |b| b[0]) }
    pub fn r16(&mut self, a: u64) -> u16 { self.read(a, 2).map_or(0, |b| u16::from_le_bytes(b.try_into().unwrap())) }
    pub fn r32(&mut self, a: u64) -> u32 { self.read(a, 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap())) }
    pub fn r64(&mut self, a: u64) -> u64 { self.read(a, 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap())) }
    pub fn w8(&mut self, a: u64, v: u8) { self.write(a, &[v]); }
    pub fn w16(&mut self, a: u64, v: u16) { self.write(a, &v.to_le_bytes()); }
    pub fn w32(&mut self, a: u64, v: u32) { self.write(a, &v.to_le_bytes()); }
    pub fn w64(&mut self, a: u64, v: u64) { self.write(a, &v.to_le_bytes()); }
    pub fn cstr(&mut self, a: u64) -> String {
        if a == 0 { return String::new(); }
        let mut out = vec![];
        let mut p = a;
        while out.len() < 0x10000 { let Some(c) = self.read(p, 64) else { break }; if let Some(n) = c.iter().position(|&x| x == 0) { out.extend_from_slice(&c[..n]); break; } out.extend_from_slice(&c); p += 64; }
        out.iter().map(|&c| c as char).collect()
    }
    pub fn wstr(&mut self, a: u64) -> String {
        if a == 0 { return String::new(); }
        let mut out = vec![];
        let mut p = a;
        'o: while out.len() < 0x8000 { let Some(c) = self.read(p, 64) else { break }; for ch in c.chunks(2) { let w = u16::from_le_bytes([ch[0], ch[1]]); if w == 0 { break 'o; } out.push(w); } p += 64; }
        String::from_utf16_lossy(&out)
    }
    pub fn wstr_n(&mut self, a: u64, n: usize) -> String {
        let b = self.read(a, n * 2).unwrap_or_default();
        String::from_utf16_lossy(&b.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
    }
    pub fn ustr(&mut self, us: u64) -> String { if us == 0 { return String::new(); } let n = self.r16(us) as usize / 2; let b = self.rp(us + self.ps()); self.wstr_n(b, n) }
    pub fn put_cstr(&mut self, a: u64, s: &str) { let mut b: Vec<u8> = s.chars().map(|c| if (c as u32) < 256 { c as u8 } else { b'?' }).collect(); b.push(0); self.write(a, &b); }
    pub fn put_wstr(&mut self, a: u64, s: &str) { let mut b: Vec<u8> = s.encode_utf16().flat_map(|w| w.to_le_bytes()).collect(); b.extend([0, 0]); self.write(a, &b); }

    // ---------------------------------------------------------------- allocation
    pub fn region_of(&self, a: u64) -> Option<(u64, u64, u32)> {
        let (&b, &(s, p, _)) = self.regions.range(..=a).next_back()?;
        (a < b + s).then_some((b, s, p))
    }
    /// First free, aligned range at or above `from`. Under xbt, guest addresses fold modulo 4 GiB,
    /// so the range must also not collide with any mapping's folded range.
    pub fn find_free(&self, size: u64, from: u64, align: u64) -> u64 {
        let mut start = from;
        for _ in 0..0x10_0000 {
            let a = self.find_free_raw(size, start, align);
            if self.xbt.is_none() || self.alias_free(a, size) { return a; }
            start = a + align;
        }
        start
    }
    fn alias_free(&self, a: u64, size: u64) -> bool {
        let m = 0xffff_ffffu64;
        let (lo, hi) = (a & m, (a & m) + size);
        hi <= 1 << 32 && !self.regions.iter().any(|(&b, &(s, _, _))| { let bl = b & m; bl < hi && lo < bl + s })
    }
    fn find_free_raw(&self, size: u64, from: u64, align: u64) -> u64 {
        let mut a = (from + align - 1) & !(align - 1);
        for (&b, &(s, _, _)) in self.regions.range(..) {
            if b + s <= a { continue; }
            if b >= a + size { break; }
            a = (b + s + align - 1) & !(align - 1);
        }
        a
    }
    pub fn map(&mut self, base: u64, size: u64, prot: u32, tag: &str) -> bool {
        let size = (size + 0xfff) & !0xfff;
        if let Some(x) = &mut self.xbt { if !x.mem.map(base, size, xbt_perm(prot_to_perm(prot))) { return false; } }
        else if !self.vm.cpu.mem.map_memory_len(base, size, Mapping { perm: perm::MAP | perm::INIT | prot_to_perm(prot), value: 0 }) { return false; }
        self.regions.insert(base, (size, prot, tag.into()));
        true
    }
    pub fn alloc(&mut self, size: u64, prot: u32, tag: &str) -> u64 {
        let a = self.find_free((size + 0xfff) & !0xfff, 0x0040_0000, 0x10000);
        assert!(self.map(a, size, prot, tag), "alloc {a:#x} {size:#x}");
        a
    }
    pub fn unmap(&mut self, base: u64) -> bool {
        let Some((s, _, _)) = self.regions.remove(&base) else { return false };
        if let Some(x) = &mut self.xbt { x.unmap(base, s); return true; }
        self.vm.cpu.mem.unmap_memory_len(base, s);
        true
    }
    pub fn misc(&mut self, n: u64) -> u64 { let a = (self.misc_next + 15) & !15; self.misc_next = a + n; assert!(self.misc_next < MISC + MISC_SIZE); a }
    pub fn misc_wstr(&mut self, s: &str) -> u64 { let a = self.misc((s.len() as u64 + 1) * 2 * 2); self.put_wstr(a, s); a }
    pub fn misc_cstr(&mut self, s: &str) -> u64 { let a = self.misc(s.len() as u64 * 2 + 1); self.put_cstr(a, s); a }
    pub fn misc_ustr(&mut self, s: &str) -> u64 { let us = self.misc(16); self.set_ustr(us, s); us }
    pub fn set_ustr(&mut self, us: u64, s: &str) {
        let n = s.encode_utf16().count() as u16 * 2;
        let b = self.misc_wstr(s);
        self.w16(us, n); self.w16(us + 2, n + 2); let o = self.ps(); self.wp(us + o, b);
    }

    pub fn heap_alloc(&mut self, size: u64, zero: bool) -> u64 {
        // Large blocks get their own mapping so freeing them returns the memory (realloc-growth patterns
        // would otherwise never reuse exact-size free lists).
        if size >= 0x40000 {
            let a = self.alloc(size, 4, "heap");
            self.heap_sizes.insert(a, size);
            return a;
        }
        let sz = (size.max(1) + 15) & !15;
        if let Some(a) = self.heap_free.get_mut(&sz).and_then(|v| v.pop()) {
            if zero { let z = vec![0u8; sz as usize]; self.write(a, &z); }
            self.heap_sizes.insert(a, size);
            return a;
        }
        if self.heap_cur + sz + 16 > self.heap_end {
            let chunk = (sz + 16).max(0x100_0000);
            self.heap_cur = self.alloc(chunk, 4, "heap");
            self.heap_end = self.heap_cur + chunk;
        }
        let a = self.heap_cur + 16;
        self.heap_cur += sz + 16;
        self.heap_sizes.insert(a, size);
        a
    }
    /// Allocation from heap `h`: executable memory for HEAP_CREATE_ENABLE_EXECUTE heaps.
    pub fn heap_alloc_in(&mut self, h: u64, size: u64, zero: bool) -> u64 {
        if !self.exec_heaps.contains(&h) { return self.heap_alloc(size, zero); }
        let sz = (size.max(1) + 15) & !15;
        let a = match self.heap_free.get_mut(&(sz | 1 << 63)).and_then(|v| v.pop()) {
            Some(a) => { if zero { let z = vec![0u8; sz as usize]; self.write(a, &z); } a }
            None => {
                if self.xheap.0 + sz + 16 > self.xheap.1 {
                    let chunk = (sz + 16).max(0x10_0000);
                    let c = self.alloc(chunk, 0x40, "exec heap");
                    self.xheap = (c, c + chunk);
                }
                let a = self.xheap.0 + 16;
                self.xheap.0 += sz + 16;
                a
            }
        };
        self.heap_sizes.insert(a, size);
        self.xheap_blocks.insert(a);
        a
    }
    pub fn heap_free(&mut self, a: u64) -> bool {
        if self.xheap_blocks.remove(&a) {
            let Some(s) = self.heap_sizes.remove(&a) else { return false };
            self.heap_free.entry(((s.max(1) + 15) & !15) | 1 << 63).or_default().push(a);
            return true;
        }
        let Some(s) = self.heap_sizes.remove(&a) else { return false };
        if s >= 0x40000 { self.unmap(a); return true; }
        self.heap_free.entry((s.max(1) + 15) & !15).or_default().push(a);
        true
    }
    pub fn new_handle(&mut self, o: Obj) -> u64 { let h = self.next_handle; self.next_handle += 4; self.handles.insert(h, o); h }

    // ---------------------------------------------------------------- logging
    pub fn logln(&mut self, s: &str) {
        let _ = writeln!(self.log, "{s}");
        if self.verbose { eprintln!("{s}"); }
    }
    pub fn note(&mut self, s: String) { self.logln(&format!("  !! {s}")); self.iocs.notes.push(s); }
    pub fn tid(&self) -> u32 { self.threads.get(self.cur).map_or(0, |t| t.tid) }
    pub fn teb(&self) -> u64 { self.threads[self.cur].teb }
    pub fn set_last_error(&mut self, e: u32) { let t = self.teb() + self.o(0x68, 0x34); self.w32(t, e); }
    pub fn last_error(&mut self) -> u32 { let t = self.teb() + self.o(0x68, 0x34); self.r32(t) }
    /// PEB field: x64 offset `o64`, x86 offset `o32`.
    pub fn peb(&self, o64: u64, o32: u64) -> u64 { if self.x86 { PEB + o32 } else if self.wow64 { PEB64 + o64 } else { PEB + o64 } }
    /// NT_TIB.StackBase / StackLimit of the current thread.
    pub fn stack_base(&mut self) -> u64 { let t = self.teb() + self.o(8, 4); self.rp(t) }
    pub fn stack_limit(&mut self) -> u64 { let t = self.teb() + self.o(0x10, 8); self.rp(t) }
    pub fn now_ms(&self) -> u64 { self.clock_ms + self.xbt.as_ref().map_or_else(|| self.vm.cpu.icount, |x| x.icount_ro()) / 1_000_000 }
    pub fn filetime(&self) -> u64 { self.start_filetime + self.now_ms() * 10_000 }

    // ---------------------------------------------------------------- loader
    pub fn load_apiset(&mut self) {
        let sys32 = std::env::var("SystemRoot").unwrap_or("C:\\Windows".into()) + "\\System32";
        let Ok(data) = std::fs::read(format!("{sys32}\\apisetschema.dll")) else { return };
        let Ok(pe) = Pe::parse(data) else { return };
        let Some(sec) = pe.sections.iter().find(|s| s.name == ".apiset") else { return };
        let b = &pe.data[sec.raw_off as usize..(sec.raw_off + sec.raw_size) as usize];
        if pe::u32_at(b, 0) != 6 { return; }
        let (count, eoff) = (pe::u32_at(b, 12) as usize, pe::u32_at(b, 16) as usize);
        let ws = |o: usize, n: usize| String::from_utf16_lossy(&b[o..o + n].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()).to_lowercase();
        for i in 0..count {
            let e = eoff + i * 24;
            let (no, hl, vo, vc) = (pe::u32_at(b, e + 4) as usize, pe::u32_at(b, e + 12) as usize, pe::u32_at(b, e + 16) as usize, pe::u32_at(b, e + 20));
            if vc == 0 { continue; }
            let host = ws(pe::u32_at(b, vo + 12) as usize, pe::u32_at(b, vo + 16) as usize);
            let alt = (1..vc as usize).map(|j| { let v = vo + 20 * j; (ws(pe::u32_at(b, v + 4) as usize, pe::u32_at(b, v + 8) as usize), ws(pe::u32_at(b, v + 12) as usize, pe::u32_at(b, v + 16) as usize)) }).collect();
            if !host.is_empty() { self.apiset.push((ws(no, hl), host, alt)); }
        }
        // Make the schema visible to code that walks PEB->ApiSetMap.
        let a = self.alloc(b.len() as u64, 2, "apiset");
        let b = b.to_vec();
        self.write(a, &b);
        let p = self.peb(0x68, 0x38); self.wp(p, a);
    }

    pub fn canon(&self, name: &str) -> String { self.canon_from(name, "") }
    /// Canonical module name; API-set names resolve through the schema, honouring per-importer redirects.
    pub fn canon_from(&self, name: &str, importer: &str) -> String {
        let mut n = name.rsplit(['\\', '/']).next().unwrap_or(name).to_lowercase();
        if !n.contains('.') { n += ".dll"; }
        if n.starts_with("api-ms-") || n.starts_with("ext-ms-") {
            let stem = n.trim_end_matches(".dll");
            let key = stem.rsplit_once('-').map_or(stem, |(a, _)| a);
            if let Some((_, host, alt)) = self.apiset.iter().find(|(k, _, _)| k == key) {
                return alt.iter().find(|(imp, _)| !importer.is_empty() && imp == importer).map_or(host.clone(), |(_, h)| h.clone());
            }
            return if n.starts_with("api-ms-win-crt-") { "ucrtbase.dll".into() } else { "kernelbase.dll".into() };
        }
        n
    }

    pub fn load_dll(&mut self, name: &str) -> Option<usize> { self.load_dll_from(name, "") }
    pub fn load_dll_from(&mut self, name: &str, importer: &str) -> Option<usize> {
        let n = self.canon_from(name, importer);
        if let Some(&i) = self.by_name.get(&n) { return Some(i); }
        // DLLs the sample dropped: the explicit path, then the DLL search dirs, in the virtual FS. Sample code => real.
        let file = name.rsplit(['\\', '/']).next().unwrap_or(name).to_lowercase();
        if n == file || n == file.clone() + ".dll" {
            let mut cands = vec![];
            if name.contains(['\\', '/']) { cands.push(crate::api::sys::norm_path(name)); }
            cands.extend(self.dll_dirs.iter().map(|d| format!("{d}\\{n}")));
            if let Some((p, data)) = cands.iter().find_map(|p| self.vfs.get(p).filter(|d| d.starts_with(b"MZ")).map(|d| (p.clone(), d.clone()))) {
                return self.load_image(data, &n, &p, true, false);
            }
        }
        // Runtime files the host provides read-only (.NET framework and native-image trees): real code.
        if name.contains(['\\', '/']) {
            let p = crate::api::sys::norm_path(name);
            if let Some(d) = crate::api::host::file(&p) { return self.load_image(d, &n, name, true, false); }
        }
        let local = format!("{}\\{n}", self.sample_dir);
        let sys = format!("{}\\{n}", self.sysdir);
        let (path, real) = if std::path::Path::new(&local).exists() && !self.sample_dir.is_empty() { (local, true) }
            else if std::path::Path::new(&sys).exists() { (sys, REAL_DLLS.contains(&n.as_str())) }
            else { return None };
        let data = std::fs::read(&path).ok()?;
        let fake = if real && path.starts_with(&self.sample_dir) { format!("{}\\{n}", dirname(&self.exe_path)) } else { format!("C:\\Windows\\System32\\{n}") };
        self.load_image(data, &n, &fake, real, false)
    }

    pub fn load_image(&mut self, data: Vec<u8>, name: &str, fake_path: &str, real: bool, is_exe: bool) -> Option<usize> {
        let t0 = std::time::Instant::now();
        let pe = Pe::parse(data).ok()?;
        // An IL-only .NET exe is mapped whatever its PE bitness; mscoree fixes the headers up.
        let il_only = is_exe && pe.dirs[pe::DIR_CLR].0 != 0;
        if il_only { self.dotnet = true; }
        if pe.is64 == self.x86 && !il_only { self.logln(&format!("  [{name}: {}-bit image in a {}-bit process, not loaded]", if pe.is64 { 64 } else { 32 }, if self.x86 { 32 } else { 64 })); return None; }
        let size = (pe.size_of_image as u64 + 0xfff) & !0xfff;
        let want = pe.image_base;
        let base = if (is_exe || want >= 0x1_0000_0000) && self.find_free(size, want, 0x1000) == want && want != 0x1_8000_0000 { want }
            else { self.find_free(size, self.dll_zone(), 0x10000) };
        if base != want && pe.dirs.get(pe::DIR_RELOC).is_none_or(|d| d.1 == 0) {
            // Same as the icicle path: load it anyway (forwarder/data-only DLLs need no fixups).
            self.logln(&format!("  [{name}: no relocations, loaded at {base:#x} instead of {want:#x}]"));
        }
        if !self.map(base, size, if real { 0x40 } else { 4 }, name) { return None; }
        let (is64, delta) = (pe.is64, base.wrapping_sub(want));
        let lay = |img: &mut [u8]| {
            pe.fill(img);
            pe::relocate(img, pe.dirs[pe::DIR_RELOC], delta);
            // Like the Windows loader, the mapped header's ImageBase holds the actual base (code that
            // checks its own integrity derives the relocation delta from it).
            if delta != 0 && img.len() >= 0x40 {
                let nt = u32::from_le_bytes(img[0x3c..0x40].try_into().unwrap()) as usize;
                if is64 && nt + 0x18 + 0x20 <= img.len() { img[nt + 0x18 + 0x18..nt + 0x18 + 0x20].copy_from_slice(&base.to_le_bytes()); }
                if !is64 && nt + 0x18 + 0x20 <= img.len() { img[nt + 0x18 + 0x1c..nt + 0x18 + 0x20].copy_from_slice(&(base as u32).to_le_bytes()); }
            }
        };
        // xbt: build the image in place in the fresh mapping (no staging copy).
        let isz = (pe.size_of_image as u64).min(size);
        let staged = match self.xbt.as_mut().and_then(|x| x.mem.view_mut(base, isz, lay)) {
            Some(()) => None,
            None => { let mut img = vec![0u8; isz as usize]; lay(&mut img); self.write(base, &img); Some(img) }
        };
        // Parsing reads the mapped image (in guest memory or the staged copy).
        let parse = |e: &Self, f: &mut dyn FnMut(&[u8])| match &staged { Some(i) => f(i), None => { e.xbt.as_ref().unwrap().mem.view(base, isz, |i| f(i)); } };
        let (mut exps, mut imps, mut tls) = (vec![], vec![], None);
        let link = (real || is_exe) && pe.is64 != self.x86;
        let (dexp, dimp, dtls, x86) = (pe.dirs[pe::DIR_EXPORT], pe.dirs[pe::DIR_IMPORT], pe.dirs[pe::DIR_TLS], self.x86);
        parse(self, &mut |i| {
            exps = pe::exports(i, dexp);
            if link { imps = pe::imports(i, dimp, !x86); tls = pe::tls_dir(i, dtls, x86); }
        });
        if real {
            // Executable bits follow section characteristics; everything stays writable (we do not emulate W^X faults).
            self.protect(base, size, RW);
            for s in &pe.sections {
                if s.chars & 0x2000_0000 != 0 && s.vsize > 0 {
                    self.protect(base + s.va as u64, (s.vsize as u64 + 0xfff) & !0xfff, RWX);
                }
            }
        }
        let mut m = Module {
            name: name.into(), path: fake_path.into(), base, size, entry: if pe.entry != 0 { base + pe.entry as u64 } else { 0 }, real,
            exports: HashMap::new(), ordinals: HashMap::new(), pdata: pe.dirs[pe::DIR_EXCEPTION], ldr: 0,
        };
        for e in exps {
            if let Some(n) = &e.name { m.exports.insert(n.clone(), (e.rva, e.forwarder.clone())); }
            m.ordinals.insert(e.ordinal, (e.rva, e.forwarder));
        }
        let idx = self.modules.len();
        if !real {
            let mut names: Vec<_> = m.exports.iter().filter(|(_, (_, f))| f.is_none()).map(|(n, (r, _))| (*r, n.clone())).collect();
            names.sort();
            for (r, n) in names { self.rev.entry(base + r as u64).or_insert((idx, n)); }
            for (o, (r, f)) in &m.ordinals { if f.is_none() { self.rev.entry(base + *r as u64).or_insert((idx, format!("#{o}"))); } }
        }
        self.by_name.insert(name.into(), idx);
        self.modules.push(m);
        self.add_ldr_entry(idx);
        self.load_ns += t0.elapsed().as_nanos() as u64;
        if link {
            self.resolve_imports(idx, imps);
            if let Some(t) = tls { self.setup_tls(t); }
            if !is_exe { self.init_order.push(idx); }
        }
        Some(idx)
    }

    fn resolve_imports(&mut self, idx: usize, imps: Vec<pe::Import>) {
        let base = self.modules[idx].base;
        let me = self.modules[idx].name.clone();
        for imp in imps {
            let dll = self.load_dll_from(&imp.dll, &me);
            for (iat, by) in imp.entries {
                let (key, addr) = match &by {
                    pe::ImportBy::Name(n) => (n.clone(), dll.and_then(|d| self.export_addr(d, n, 0))),
                    pe::ImportBy::Ordinal(o) => (format!("#{o}"), dll.and_then(|d| self.export_ord(d, *o as u32, 0))),
                };
                let addr = addr.unwrap_or_else(|| self.stub(&self.canon_from(&imp.dll, &me), &key));
                self.wp(base + iat as u64, addr);
            }
        }
    }

    /// A trap address for an import we could not resolve.
    pub fn stub(&mut self, dll: &str, name: &str) -> u64 {
        let key = format!("{dll}!{name}");
        if let Some(&a) = self.stubs.get(&key) { return a; }
        if self.stub_next & 0xffff == 0 { assert!(self.map(self.stub_next, 0x10000, 2, "stubs")); }
        let a = self.stub_next;
        self.stub_next += 16;
        let mi = self.by_name.get(dll).copied().unwrap_or(usize::MAX);
        self.rev.insert(a, (mi, name.into()));
        self.stubs.insert(key, a);
        a
    }

    fn resolve_fwd(&mut self, from: usize, fwd: &str, depth: u32) -> Option<u64> {
        let (dll, sym) = fwd.rsplit_once('.')?;
        let me = self.modules[from].name.clone();
        let d = self.load_dll_from(dll, &me)?;
        match sym.strip_prefix('#') { Some(o) => self.export_ord(d, o.parse().ok()?, depth + 1), None => self.export_addr(d, sym, depth + 1) }
    }
    pub fn export_addr(&mut self, mi: usize, name: &str, depth: u32) -> Option<u64> {
        if depth > 8 { return None; }
        let (rva, fwd) = self.modules[mi].exports.get(name)?.clone();
        match fwd { Some(f) => self.resolve_fwd(mi, &f, depth), None => Some(self.modules[mi].base + rva as u64) }
    }
    pub fn export_ord(&mut self, mi: usize, o: u32, depth: u32) -> Option<u64> {
        if depth > 8 { return None; }
        let (rva, fwd) = self.modules[mi].ordinals.get(&o)?.clone();
        match fwd { Some(f) => self.resolve_fwd(mi, &f, depth), None => Some(self.modules[mi].base + rva as u64) }
    }
    pub fn module_at(&self, a: u64) -> Option<usize> { self.modules.iter().position(|m| a >= m.base && a < m.base + m.size) }
    pub fn module_by_base(&self, a: u64) -> Option<usize> { self.modules.iter().position(|m| m.base == a) }

    fn setup_tls(&mut self, (start, end, idx_va, zf): (u64, u64, u64, u32)) {
        let template = if end > start { self.read(start, (end - start) as usize).unwrap_or_default() } else { vec![] };
        let i = self.tls_templates.len() as u32;
        if idx_va != 0 { self.w32(idx_va, i); }
        self.tls_templates.push((i, template, zf as u64));
        // A DLL with static TLS loaded at run time: every existing thread gets its slot (as the
        // Windows loader does since Vista), or `gs:[0x58]`/`fs:[0x2c]` lookups read nothing.
        if self.tls_live { self.add_tls_slot(i as usize); }
    }
    fn add_tls_slot(&mut self, k: usize) {
        let mode = self.x86;
        self.x86 = self.wow64;
        let (ps, n, off) = (self.ps(), self.tls_templates.len(), self.o(0x58, 0x2c));
        for t in 0..self.threads.len() {
            let teb = self.threads[t].teb;
            let old = self.rp(teb + off);
            let arr = self.heap_alloc(ps * n as u64, true);
            for j in 0..k { if old != 0 { let v = self.rp(old + ps * j as u64); self.wp(arr + ps * j as u64, v); } }
            let (_, tpl, zf) = self.tls_templates[k].clone();
            let blk = self.heap_alloc(tpl.len() as u64 + zf + 16, true);
            self.write(blk, &tpl);
            self.wp(arr + ps * k as u64, blk);
            self.wp(teb + off, arr);
        }
        self.x86 = mode;
    }

    pub fn tls_callbacks(&mut self, idx: usize) -> Vec<u64> {
        let m = &self.modules[idx];
        let (base, b) = (m.base, m.base);
        let dir_rva = { let nt = self.r32(b + 0x3c) as u64; let d = self.o(0x70, 0x60); self.r32(b + nt + 0x18 + d + 9 * 8) as u64 };
        if dir_rva == 0 { return vec![]; }
        let mut cbs = vec![];
        let ps = self.ps();
        let mut p = self.rp(base + dir_rva + 3 * ps);
        while p != 0 { let f = self.rp(p); if f == 0 || cbs.len() > 32 { break; } cbs.push(f); p += ps; }
        cbs
    }

    fn add_ldr_entry(&mut self, idx: usize) {
        let ldr = { let p = self.peb(0x18, 0xc); self.rp(p) };
        let e = self.misc(0x140);
        let m = &self.modules[idx];
        let (base, entry, size, path, name) = (m.base, m.entry, m.size, m.path.clone(), m.path.rsplit('\\').next().unwrap().to_string());
        // LDR_DATA_TABLE_ENTRY: x64 / x86 offsets.
        let o = |a: u64, b: u64| if self.x86 { b } else { a };
        let (dllbase, ep, sz, full, short, flags, cnt, hash) = (o(0x30, 0x18), o(0x38, 0x1c), o(0x40, 0x20), o(0x48, 0x24), o(0x58, 0x2c), o(0x68, 0x34), o(0x6c, 0x38), o(0x70, 0x3c));
        let ps = self.ps();
        self.wp(e + dllbase, base); self.wp(e + ep, entry); self.w32(e + sz, size as u32);
        self.set_ustr(e + full, &path); self.set_ustr(e + short, &name);
        self.w32(e + flags, 0x000c_c004); self.w16(e + cnt, 0xffff);
        self.wp(e + hash, e + hash); self.wp(e + hash + ps, e + hash); // HashLinks (self-linked)
        // PEB_LDR_DATA list heads (load, memory, init order) and the matching links in the entry.
        for k in 0..3u64 {
            let head = ldr + if self.x86 { 0xc + 8 * k } else { 0x10 + 0x10 * k };
            let link = e + 2 * ps * k;
            let tail = self.rp(head + ps);
            self.wp(link, head); self.wp(link + ps, tail); self.wp(tail, link); self.wp(head + ps, link);
        }
        self.modules[idx].ldr = e;
    }

    // ---------------------------------------------------------------- process setup
    pub fn setup_process(&mut self, exe_bytes: Vec<u8>, exe_name: &str, sample_dir: &str, args: &str) -> Result<(), String> {
        // Keep the exe's preferred range free (many exes, e.g. MinGW, have no .reloc and must load there).
        let pref = Pe::parse(exe_bytes.clone()).ok().map(|p| (p.image_base, (p.size_of_image as u64 + 0xfff) & !0xfff));
        if let Some((b, s)) = pref { self.regions.insert(b, (s, 0, "reserve".into())); }
        assert!(self.map(TRAP_NESTED, 0x1000, 2, "trap"));
        assert!(self.map(MISC, MISC_SIZE, 4, "misc"));
        assert!(self.map(KUSER, 0x1000, 2, "kuser_shared_data"));
        assert!(self.map(PEB, 0x1000, 4, "peb"));
        if self.exe_path.is_empty() { self.exe_path = format!("C:\\Users\\Admin\\Desktop\\{exe_name}"); }
        self.dll_dirs.push(dirname(&self.exe_path).to_lowercase());
        self.sample_dir = sample_dir.into();
        self.init_kuser();
        // PEB
        let ldr = self.misc(0x58);
        let ps = self.ps();
        self.w32(ldr, self.o(0x58, 0x30) as u32); self.w8(ldr + 4, 1);
        for k in 0..3u64 { let h = ldr + if self.x86 { 0xc + 8 * k } else { 0x10 + 0x10 * k }; self.wp(h, h); self.wp(h + ps, h); }
        let p = self.peb(0x18, 0xc); self.wp(p, ldr);
        let heap = self.misc(0x100);
        // Heap Flags / ForceFlags (anti-debug checks read them): Win10 offsets, plus the pre-Vista ones.
        let (hf, hff) = (self.o(0x70, 0x40), self.o(0x74, 0x44));
        self.w32(heap + hf, 2); self.w32(heap + hff, 0); self.w32(heap + 0x0c, 2); self.w32(heap + 0x10, 0);
        let p = self.peb(0x30, 0x18); self.wp(p, heap);
        let p = self.peb(0xb8, 0x64); self.w32(p, 4); // NumberOfProcessors
        let p = self.peb(0xbc, 0x68); self.w32(p, 0); // NtGlobalFlag
        let v = self.peb(0x118, 0xa4); self.w32(v, 10); self.w32(v + 4, 0);
        let build = self.r32(KUSER + 0x260); self.w16(v + 8, build as u16); self.w32(v + 0xc, 2);
        let p = self.peb(0x2c0, 0x1d4); self.w32(p, 1); // SessionId
        self.load_apiset();

        let cmd = if !self.cmdline.is_empty() { self.cmdline.clone() } else if args.is_empty() { format!("\"{}\"", self.exe_path) } else { format!("\"{}\" {args}", self.exe_path) };
        self.cmdline_w = self.misc_wstr(&cmd);
        self.cmdline_a = self.misc_cstr(&cmd);
        if self.env.is_empty() { self.env = DEFAULT_ENV.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(); }
        if self.x86 {
            // What WOW64 shows a 32-bit process.
            for (k, v) in [("PROCESSOR_ARCHITECTURE", "x86"), ("PROCESSOR_ARCHITEW6432", "AMD64"), ("ProgramFiles", r"C:\Program Files (x86)"), ("ProgramW6432", r"C:\Program Files")] {
                self.env.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
                self.env.push((k.into(), v.into()));
            }
        }
        let pp = self.misc(0x440);
        self.w32(pp, 0x440); self.w32(pp + 4, 0x440); self.w32(pp + 8, 1);
        // RTL_USER_PROCESS_PARAMETERS: CurrentDirectory, DllPath, ImagePathName, CommandLine, WindowTitle.
        let cwd = dirname(&self.exe_path) + "\\";
        let a = pp + self.o(0x38, 0x24); self.set_ustr(a, &cwd);
        let a = pp + self.o(0x50, 0x30); self.set_ustr(a, "C:\\Windows\\system32;C:\\Windows");
        let ep = self.exe_path.clone();
        let a = pp + self.o(0x60, 0x38); self.set_ustr(a, &ep);
        let a = pp + self.o(0x70, 0x40); self.set_ustr(a, &cmd);
        let a = pp + self.o(0xb0, 0x70); self.set_ustr(a, &ep);
        let p = self.peb(0x20, 0x10); self.wp(p, pp);
        self.build_env_block();
        self.vfs.insert(self.exe_path.to_lowercase(), exe_bytes.clone());

        // Main thread first so TEB/last-error exist while loading.
        self.new_thread(0, 0, false);
        self.load_thread_regs(0);
        if let Some((b, _)) = pref { self.regions.remove(&b); }
        let exe = self.load_image(exe_bytes, &exe_name.to_lowercase(), &ep.clone(), true, true).ok_or("exe load failed")?;
        self.exe = exe;
        let eb = self.modules[exe].base;
        let p = self.peb(0x10, 8); self.wp(p, eb);
        // Windows always maps these, in this order, right after the exe.
        for d in ["ntdll.dll", "kernel32.dll", "kernelbase.dll"] { self.load_dll(d); }
        self.setup_thread_tls(0);
        self.tls_live = true;
        if self.wow64 { self.setup_wow64_side(); }
        Ok(())
    }

    /// WOW64: the 64-bit view heaven's-gate code walks. PEB64 (ImageBaseAddress, Ldr with the exe and
    /// the 64-bit ntdll, process heap), the 64-bit ntdll itself (data-only, exports trap to the handlers).
    fn setup_wow64_side(&mut self) {
        assert!(self.map(PEB64, 0x1000, 4, "peb64"));
        self.x86 = false;
        let ldr = self.misc(0x58);
        self.w32(ldr, 0x58); self.w8(ldr + 4, 1);
        for k in 0..3u64 { let h = ldr + 0x10 + 0x10 * k; self.w64(h, h); self.w64(h + 8, h); }
        self.w64(PEB64 + 0x18, ldr);
        let heap = self.r32(PEB + 0x18) as u64;
        self.w64(PEB64 + 0x30, heap);
        let eb = self.modules[self.exe].base;
        self.w64(PEB64 + 0x10, eb);
        self.w32(PEB64 + 0xb8, 4);
        self.w32(PEB64 + 0x118, 10); let b = self.r32(KUSER + 0x260); self.w16(PEB64 + 0x120, b as u16); self.w32(PEB64 + 0x124, 2);
        let exe = self.exe;
        self.add_ldr_entry(exe);
        let sys32 = std::env::var("SystemRoot").unwrap_or("C:\\Windows".into()) + "\\System32\\ntdll.dll";
        if let Ok(d) = std::fs::read(&sys32) {
            let n = self.by_name.get("ntdll.dll").copied();
            if let Some(mi) = self.load_image(d, "ntdll64.dll", "C:\\Windows\\System32\\ntdll.dll", false, false) {
                self.by_name.remove("ntdll64.dll");
                self.logln(&format!("  [WOW64: 64-bit ntdll at {:#x}]", self.modules[mi].base));
            }
            if let Some(n) = n { self.by_name.insert("ntdll.dll".into(), n); }
        }
        self.x86 = true;
    }

    fn init_kuser(&mut self) {
        let k = KUSER;
        let host_build = if cfg!(windows) { unsafe { std::ptr::read_volatile((0x7ffe_0260) as *const u32) } } else { 19045 };
        self.w32(k + 0x4, 0x0fa0_0000);
        self.w16(k + 0x2c, 0x8664); self.w16(k + 0x2e, 0x8664);
        self.put_wstr(k + 0x30, "C:\\Windows");
        self.w32(k + 0x260, host_build); self.w32(k + 0x264, 1); self.w8(k + 0x268, 1);
        self.w32(k + 0x26c, 10); self.w32(k + 0x270, 0);
        for f in [1u64, 2, 3, 6, 7, 8, 9, 10, 12, 13, 17, 20, 36] { self.w8(k + 0x274 + f, 1); }
        self.w8(k + 0x2d4, 0); // KdDebuggerEnabled
        self.w32(k + 0x2e8, 0x3f_0000); // 16 GB of pages
        self.w32(k + 0x3c0, 4);
        self.update_kuser_time();
    }
    pub fn update_kuser_time(&mut self) {
        let ms = self.now_ms();
        let ft = self.filetime();
        let it = ms * 10_000 + 1_000_000_000;
        let k = KUSER;
        for (o, v) in [(0x8u64, it), (0x14, ft)] { self.w32(k + o, v as u32); self.w32(k + o + 4, (v >> 32) as u32); self.w32(k + o + 8, (v >> 32) as u32); }
        let ticks = (ms + 3_600_000) as u64;
        self.w32(k, ticks as u32);
        self.w64(k + 0x320, ticks); self.w32(k + 0x328, (ticks >> 32) as u32);
    }

    // ---------------------------------------------------------------- threads
    pub fn new_thread(&mut self, start: u64, param: u64, suspended: bool) -> usize {
        let mode = self.x86;
        self.x86 = self.wow64;
        let i = self.threads.len();
        let (teb, teb64) = if self.wow64 { let b = TEB0 + i as u64 * 0x4000; (b + 0x2000, b) } else { (TEB0 + i as u64 * 0x2000, 0) };
        let (tb, tl) = if self.wow64 { (teb64, 0x4000) } else { (teb, 0x2000) };
        assert!(self.map(tb, tl, 4, "teb"));
        let stack = self.alloc(0x10_0000, 4, "stack");
        let top = stack + 0x10_0000;
        let tid = 0x1000 + i as u32 * 4 + 0x10;
        if self.x86 {
            // NT_TIB: ExceptionList (end of SEH chain), StackBase, StackLimit, ..., Self; ClientId; PEB.
            self.w32(teb, 0xffff_ffff); self.w32(teb + 4, top as u32); self.w32(teb + 8, stack as u32);
            self.w32(teb + 0x18, teb as u32); self.w32(teb + 0x20, 0x1234); self.w32(teb + 0x24, tid); self.w32(teb + 0x30, PEB as u32);
            self.w32(teb + 0xe0c, stack as u32); // DeallocationStack
            self.w32(teb + 0xc0, TRAP_WOW64 as u32); // WOW32Reserved: syscall gate
            self.w32(teb + 0xf70, teb64 as u32); // GdiBatchCount: TEB64 under WOW64
            self.w32(teb + 0xfdc, (-0x2000i32) as u32); // WowTebOffset
            // TEB64: NT_TIB (stack, Self), ClientId, PEB64, WowTebOffset.
            self.w64(teb64 + 8, top); self.w64(teb64 + 0x10, stack); self.w64(teb64 + 0x30, teb64);
            self.w64(teb64 + 0x40, 0x1234); self.w64(teb64 + 0x48, tid as u64); self.w64(teb64 + 0x60, PEB64);
            self.w32(teb64 + 0x180c, 0x2000);
        } else {
            self.w64(teb, u64::MAX); self.w64(teb + 8, top); self.w64(teb + 0x10, stack);
            self.w64(teb + 0x30, teb); self.w64(teb + 0x38, 0);
            self.w64(teb + 0x40, 0x1234); self.w64(teb + 0x48, tid as u64); self.w64(teb + 0x60, PEB);
            self.w64(teb + 0x1478, stack); // DeallocationStack
        }
        self.threads.push(Thread { tid, teb, regs: None, state: if suspended { TState::Suspended } else { TState::Run }, fls: HashMap::new(), sleep_until: 0 });
        if i > 0 { self.setup_thread_tls(i); }
        // Build the initial register file from the current one.
        let saved = self.save_regs();
        let mut sp = (top - 0x100) & !0xf;
        if self.x86 { sp -= 4; self.w32(sp, param as u32); } // stdcall start(param)
        sp -= self.ps();
        self.wp(sp, TRAP_THREAD);
        self.sg(RSP, sp); self.sg(RCX, param); self.sg(RDX, 0);
        if self.xbt.is_none() {
            // Windows user-mode selectors (icicle starts them at 0; xbt reports them itself).
            let s = &self.vm.cpu.arch.sleigh;
            let regs: Vec<_> = [("DS", 0x2b), ("ES", 0x2b), ("SS", 0x2b), ("FS", 0x53), ("GS", 0x2b), ("CS", 0x33)].iter().filter_map(|&(n, v)| s.get_varnode(n).map(|r| (r, v))).collect();
            for (r, v) in regs { self.vm.cpu.write_reg(r, v); }
        }
        if self.wow64 {
            self.set_fs_base(teb); self.set_gs_base(teb64); self.set_cs(0x23);
            self.x86 = false; self.sg(12, teb64); self.x86 = true; // WOW64 keeps the TEB64 in r12
        } else { self.set_gs_base(teb); }
        self.set_pc(start);
        let tf = self.tf_pending;
        self.set_eflags(0x202); // user mode: IF set
        self.tf_pending = tf;
        self.threads[i].regs = Some(self.save_regs());
        if i > 0 { self.restore_regs(&saved); }
        self.x86 = mode;
        i
    }
    fn setup_thread_tls(&mut self, i: usize) {
        if self.tls_templates.is_empty() { return; }
        let teb = self.threads[i].teb;
        let ps = self.ps();
        let arr = self.heap_alloc(ps * self.tls_templates.len() as u64, true);
        for (k, (_, t, zf)) in self.tls_templates.clone().into_iter().enumerate() {
            let blk = self.heap_alloc(t.len() as u64 + zf + 16, true);
            self.write(blk, &t);
            self.wp(arr + ps * k as u64, blk);
        }
        let a = teb + self.o(0x58, 0x2c); self.wp(a, arr); // ThreadLocalStoragePointer
    }
    pub fn load_thread_regs(&mut self, i: usize) {
        let r = self.threads[i].regs.take().unwrap();
        self.restore_regs(&r);
        self.cur = i;
    }
    /// Switch to the next runnable thread (round robin). Returns false if no other thread can run.
    pub fn schedule(&mut self) -> bool {
        let n = self.threads.len();
        let now = self.now_ms();
        let next = (1..=n).map(|k| (self.cur + k) % n).find(|&i| i != self.cur && self.threads[i].state == TState::Run && self.threads[i].sleep_until <= now)
            .or_else(|| (1..n).map(|k| (self.cur + k) % n).filter(|&i| self.threads[i].state == TState::Run).min_by_key(|&i| self.threads[i].sleep_until));
        let Some(next) = next else { return false };
        if self.threads[next].sleep_until > now { self.clock_ms += self.threads[next].sleep_until - now; }
        if self.threads[self.cur].state != TState::Done(0) || true {
            let r = self.save_regs();
            self.threads[self.cur].regs = Some(r);
        }
        self.load_thread_regs(next);
        true
    }
    pub fn others_runnable(&self) -> bool { self.threads.iter().enumerate().any(|(i, t)| i != self.cur && t.state == TState::Run) }

    pub fn exit_thread(&mut self, code: u32) -> bool {
        self.threads[self.cur].state = TState::Done(code);
        let tid = self.tid();
        self.logln(&format!("[thread {tid:#x} exit {code:#x}]"));
        if !self.schedule() { self.exit_code = Some(code); return false; }
        true
    }

    // ---------------------------------------------------------------- execution
    /// Call a guest function from the host and return RAX (registers are restored).
    pub fn call(&mut self, f: u64, args: &[u64]) -> Option<u64> {
        let saved = self.save_regs();
        let mut sp = (self.g(RSP) - 0x200) & !0xf;
        if self.x86 {
            // All args on the stack; stdcall or cdecl both fine since registers are restored after.
            sp -= 4 * args.len() as u64;
            for (i, &a) in args.iter().enumerate() { self.w32(sp + 4 * i as u64, a as u32); }
            sp -= 4;
            self.w32(sp, TRAP_NESTED as u32);
            self.sg(RSP, sp);
            self.set_pc(f);
            self.depth += 1;
            let stop = self.run_loop();
            self.depth -= 1;
            return match stop { Stop::Returned => { let rv = self.g(RAX); self.restore_regs(&saved); Some(rv) } _ => None };
        }
        let extra = args.len().saturating_sub(4) as u64;
        sp -= ((extra * 8 + 0x20 + 15) & !15) + 0;
        for (i, &a) in args.iter().enumerate().skip(4) { self.w64(sp + 0x20 + 8 * (i as u64 - 4) + 8, a); }
        sp -= 8;
        self.w64(sp, TRAP_NESTED);
        self.sg(RSP, sp);
        for (i, r) in [RCX, RDX, R8, R9].iter().enumerate() { if let Some(&a) = args.get(i) { self.sg(*r, a); } }
        self.set_pc(f);
        self.depth += 1;
        let stop = self.run_loop();
        self.depth -= 1;
        match stop {
            Stop::Returned => {
                let rv = self.g(RAX);
                self.restore_regs(&saved);
                Some(rv)
            }
            _ => None,
        }
    }

    /// One status line on stderr every 2 s (overwritten in place).
    pub fn print_progress(&mut self) {
        let now = std::time::Instant::now();
        if now.duration_since(self.progress.1).as_secs_f64() < 2.0 { return; }
        self.progress.1 = now;
        let t = now.duration_since(self.progress.0).as_secs_f64();
        let ic = self.icount() as f64;
        eprint!("\r[{t:6.0}s] {:.2}G/{:.0}G insn  {:.0} MIPS  {} API  {} thr  last: {:<32}",
            ic / 1e9, self.max_insn as f64 / 1e9, ic / t / 1e6, self.api_count, self.threads.len(), self.last_api);
        let _ = std::io::Write::flush(&mut std::io::stderr());
    }

    pub fn env_get(&self, k: &str) -> Option<String> { self.env.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone()) }
    pub fn env_set(&mut self, k: &str, v: Option<String>) {
        self.env.retain(|(n, _)| !n.eq_ignore_ascii_case(k));
        if let Some(v) = v { self.env.push((k.to_string(), v)); }
        self.build_env_block();
    }
    /// (Re)build the A/W environment blocks from `env` and point the process parameters at them.
    pub fn build_env_block(&mut self) {
        let joined: String = self.env.iter().map(|(k, v)| format!("{k}={v}\0")).collect::<String>() + "\0";
        let wb: Vec<u8> = joined.encode_utf16().flat_map(|w| w.to_le_bytes()).collect();
        self.env_w = self.heap_alloc(wb.len() as u64 + 4, true); let a = self.env_w; self.write(a, &wb);
        self.env_a = self.heap_alloc(joined.len() as u64 + 2, true); let a = self.env_a; self.write(a, joined.as_bytes());
        let pp = { let p = self.peb(0x20, 0x10); self.rp(p) };
        if pp != 0 { let (a, b) = (pp + self.o(0x80, 0x48), pp + self.o(0x3f0, 0x290)); self.wp(a, self.env_w); self.wp(b, wb.len() as u64); }
    }

    pub fn run_loop(&mut self) -> Stop {
        if self.xbt.is_some() { return self.run_loop_xbt(); }
        loop {
            if let Some(d) = self.abort_to {
                if self.depth > d { return Stop::Aborted; }
                self.abort_to = None;
            }
            if self.exit_code.is_some() { return Stop::Exit; }
            let ic = self.vm.cpu.icount;
            if STOP.load(std::sync::atomic::Ordering::Relaxed) { self.note("interrupted by user (Ctrl-C)".into()); self.exit_code = Some(0xffff_fffe); return Stop::Exit; }
            if ic >= self.max_insn { self.note(format!("instruction budget exhausted ({ic})")); self.exit_code = Some(0xffff_ffff); return Stop::Exit; }
            let sliced = self.depth == 0 && self.others_runnable();
            let slice = if sliced { ic + SLICE } else { ic + 200_000_000 }; // cap chunk so progress prints during long compute
            if self.tracer.is_some() { self.trace_point(); }
            self.vm.icount_limit = slice.min(self.max_insn).min(if self.smc_pending { ic } else if self.tf_pending || self.tracer.is_some() { ic + 1 } else { u64::MAX });
            let exit = self.vm.run();
            self.print_progress();
            if std::mem::take(&mut self.smc_pending) { self.flush_code(); }
            if std::mem::take(&mut self.tf_pending) && exit == VmExit::InstructionLimit {
                // Trap flag: single-step trap after the instruction following POPF.
                let ef = icicle_vm::x86::eflags(&self.vm.cpu);
                icicle_vm::x86::set_eflags(&mut self.vm.cpu, ef & !0x100);
                let pc = self.pc();
                self.hw_exception(0x8000_0004, pc, &[]);
                continue;
            }
            match exit {
                VmExit::InstructionLimit => {
                    if sliced && self.vm.cpu.icount >= slice && self.vm.cpu.icount < self.max_insn && !self.smc_pending { self.schedule(); }
                }
                VmExit::UnhandledException((code, val)) => {
                    if let Some(s) = self.on_exception(code, val) { return s; }
                }
                VmExit::Halt => { self.hw_exception(0xC000_0096, 0, &[]); }
                VmExit::Breakpoint => { let pc = self.pc(); self.hw_exception(0x8000_0003, pc, &[]); }
                other => {
                    let pc = self.pc();
                    self.note(format!("vm stopped: {other:?} at {pc:#x}"));
                    self.exit_code = Some(0xdead);
                    return Stop::Exit;
                }
            }
        }
    }

    /// Execution reached a non-executable address: API stub, nested-call or thread return trap,
    /// or a real DEP fault.
    fn exec_fault(&mut self, pc: u64) -> Option<Stop> {
        if pc == TRAP_NESTED { return Some(Stop::Returned); }
        if pc == TRAP_THREAD {
            let rv = self.g(RAX) as u32;
            if !self.exit_thread(rv) { return Some(Stop::Exit); }
            return None;
        }
        if pc == TRAP_WOW64 && self.wow64 { self.x86 = true; crate::api::wow64_syscall(self); return None; }
        self.sync_mode();
        if self.rev.contains_key(&pc) { crate::api::dispatch(self, pc); return None; }
        self.hw_exception(0xC000_0005, pc, &[8, pc]);
        None
    }

    fn trace_point(&mut self) {
        let pc = self.pc();
        let Some(t) = &mut self.tracer else { return };
        if pc == t.last_pc { return; }
        t.last_pc = pc;
        t.n += 1;
        let (n, full) = (t.n, t.n >= t.from && t.n < t.to);
        if n % t.every != 0 && !full { return; }
        let regs: Vec<u64> = (0..16).map(|i| self.g(i)).collect();
        let h = regs.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &v| (h ^ v).wrapping_mul(0x100_0000_01b3));
        let line = if full { format!("{n} {pc:#x} {}", regs.iter().map(|v| format!("{v:x}")).collect::<Vec<_>>().join(" ")) } else { format!("{n} {pc:#x} {h:016x}") };
        let t = self.tracer.as_mut().unwrap();
        let _ = writeln!(t.out, "{line}");
    }

    /// run_loop for the xbt backend: same scheduling and exception model, translated execution.
    fn run_loop_xbt(&mut self) -> Stop {
        loop {
            if let Some(d) = self.abort_to {
                if self.depth > d { return Stop::Aborted; }
                self.abort_to = None;
            }
            if self.exit_code.is_some() { return Stop::Exit; }
            let ic = self.icount();
            if STOP.load(std::sync::atomic::Ordering::Relaxed) { self.note("interrupted by user (Ctrl-C)".into()); self.exit_code = Some(0xffff_fffe); return Stop::Exit; }
            if ic >= self.max_insn { self.note(format!("instruction budget exhausted ({ic})")); self.exit_code = Some(0xffff_ffff); return Stop::Exit; }
            let sliced = self.depth == 0 && self.others_runnable();
            if self.tracer.is_some() { self.trace_point(); }
            let tracing = self.tracer.is_some();
            let was_tf = self.tf_pending;
            let x = self.xbt.as_mut().unwrap();
            x.trace = tracing;
            x.max_icount = if sliced { ic + SLICE } else { u64::MAX }.min(self.max_insn);
            let t0 = std::time::Instant::now();
            let exit = if was_tf { x.step() } else { x.run() };
            self.xbt_ns += t0.elapsed().as_nanos() as u64;
            self.print_progress();
            let pc = self.pc();
            use xbt::Exit as X;
            let stop = match exit {
                X::Step if !was_tf => None,
                X::Step => {
                    // Trap flag: single-step trap after one instruction.
                    self.tf_pending = false;
                    let pc = self.pc();
                    self.hw_exception(0x8000_0004, pc, &[]);
                    None
                }
                X::Stop => { if sliced && self.icount() < self.max_insn { self.schedule(); } None }
                X::ExecFault { pc } => self.exec_fault(pc),
                X::Syscall { .. } => { crate::api::syscall(self); None }
                X::Interrupt { pc, vector } => {
                    match vector {
                        3 => { self.set_pc(pc); self.hw_exception(0x8000_0003, pc, &[0]); }
                        1 => { self.hw_exception(0x8000_0004, pc, &[]); }
                        0x29 => {
                            let c = self.g(RCX);
                            self.note(format!("__fastfail({c:#x}) at {pc:#x}"));
                            self.exit_code = Some(0xC000_0409);
                        }
                        0x2d => { let a = pc + 2; self.set_pc(a); self.hw_exception(0x8000_0003, a, &[0]); }
                        _ => { self.set_pc(pc); self.hw_exception(0xC000_0005, pc, &[0, u64::MAX]); }
                    }
                    if self.exit_code.is_some() { Some(Stop::Exit) } else { None }
                }
                X::Cpuid { .. } => { self.cpuid(); None }
                X::Rdtsc { pc } => {
                    // Same virtual TSC as icicle: monotonic, small deltas, independent of exit cost.
                    self.tsc_calls += 1;
                    let v = 0x10000u64 + (self.tsc_calls << 10);
                    self.sg(RAX, v & 0xffff_ffff);
                    self.sg(RDX, v >> 32);
                    if self.r8(pc + 2) == 0xf9 { self.sg(RCX, 0); } // rdtscp: TSC_AUX
                    None
                }
                X::PopfTrap { pc } => {
                    // popf that sets TF: pop the flags here, then single-step the next instruction.
                    let wide = self.r8(pc) != 0x66;
                    let sp = self.g(RSP);
                    let n = if !wide { 2 } else if self.x86 { 4 } else { 8 }; // popf / popfd / popfq
                    let v = match n { 2 => (self.eflags() as u64 & !0xffff) | self.r16(sp) as u64, 4 => self.r32(sp) as u64, _ => self.r64(sp) };
                    self.sg(RSP, sp + n);
                    self.set_pc(pc + if wide { 1 } else { 2 });
                    self.set_eflags(v as u32);
                    None
                }
                X::Exception { pc, code, addr, access } => {
                    let params: Vec<u64> = if code == 0xC000_0005 { vec![access, addr] } else { vec![] };
                    self.hw_exception(code, pc, &params);
                    None
                }
                X::InvalidOpcode { pc } => { self.hw_exception(0xC000_001D, pc, &[]); None }
                X::Privileged { pc } => { self.hw_exception(0xC000_0096, pc, &[]); None }
                X::Unsupported { pc } => {
                    let b = self.here();
                    self.note(format!("xbt: instruction not supported by the translator at {} ({b})", self.describe(pc)));
                    self.exit_code = Some(0xdead);
                    Some(Stop::Exit)
                }
            };
            let _ = pc;
            // A single-stepped instruction that exited to us (cpuid, rdtsc, syscall, int) still
            // completes and traps right after itself; faults clear the pending trap.
            if was_tf && self.tf_pending {
                match exit {
                    X::Cpuid { .. } | X::Rdtsc { .. } | X::Syscall { .. } => {
                        self.tf_pending = false;
                        let pc = self.pc();
                        self.hw_exception(0x8000_0004, pc, &[]);
                    }
                    X::Exception { .. } | X::InvalidOpcode { .. } | X::Privileged { .. } | X::Interrupt { .. } => self.tf_pending = false,
                    _ => {}
                }
            }
            if let Some(s) = stop { return s; }
        }
    }

    /// CPUID for the xbt backend: the host's answers (guest code runs on this CPU, so the
    /// feature bits must match it) minus the hypervisor bit and hypervisor leaves.
    fn cpuid(&mut self) {
        let (leaf, sub) = (self.g(RAX) as u32, self.g(RCX) as u32);
        let mut r = if (0x4000_0000..0x5000_0000).contains(&leaf) { [0u32; 4] } else {
            let c = unsafe { std::arch::x86_64::__cpuid_count(leaf, sub) };
            [c.eax, c.ebx, c.ecx, c.edx]
        };
        if leaf == 1 { r[2] &= !(1 << 31); }
        // Hide what the translator traps on (so code takes its fallback path, as on a CPU without it):
        // AVX-512 (VSIB scatter/gather), TSX, PKU, WAITPKG, MOVDIR64B, ENQCMD, AMX, UINTR, CLZERO.
        if leaf == 7 && sub == 0 {
            r[1] &= !(1 << 4 | 1 << 11 | 1 << 16 | 1 << 17 | 1 << 21 | 1 << 26 | 1 << 27 | 1 << 28 | 1 << 30 | 1 << 31);
            r[2] &= !(1 << 1 | 1 << 3 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 11 | 1 << 12 | 1 << 14 | 1 << 28 | 1 << 29);
            r[3] &= !(1 << 2 | 1 << 3 | 1 << 5 | 1 << 8 | 1 << 22 | 1 << 23 | 1 << 24 | 1 << 25);
        }
        if leaf == 7 && sub == 1 { r[0] &= !(1 << 5); }
        if leaf == 0xd && sub == 0 { r[0] &= !(0xe0 | 1 << 9 | 1 << 17 | 1 << 18); }
        if leaf == 0x8000_0008 { r[1] &= !1; }
        // WINEMU_CPUID=icicle: icicle's minimal CPU (diffing the backends on the same code paths).
        if std::env::var_os("WINEMU_CPUID").is_some_and(|v| v == "icicle") {
            r = match leaf {
                0 => [0, u32::from_le_bytes(*b"Genu"), u32::from_le_bytes(*b"ntel"), u32::from_le_bytes(*b"ineI")],
                1 => [0x906e0, 0, 1 | 1 << 8 | 1 << 15 | 1 << 23 | 1 << 24, 0],
                _ => [0; 4],
            };
        }
        for (i, reg) in [RAX, 3, RCX, RDX].into_iter().enumerate() { self.sg(reg, r[i] as u64); }
    }

    fn on_exception(&mut self, code: ExceptionCode, val: u64) -> Option<Stop> {
        let pc = self.pc();
        match code {
            ExceptionCode::ExecViolation | ExceptionCode::ReadUnmapped if pc == val || code == ExceptionCode::ExecViolation => self.exec_fault(pc),
            ExceptionCode::Syscall => {
                let r = self.vm.cpu.arch.reg_next_pc; let next = self.vm.cpu.read_reg(r);
                let len = next.wrapping_sub(pc);
                let b = self.read(pc, 2).unwrap_or_default();
                if b.first() == Some(&0x0f) && b.get(1) == Some(&0x05) {
                    self.vm.cpu.resume_next();
                    crate::api::syscall(self);
                } else if val == 0xf1 && b.first() == Some(&0x9d) {
                    self.vm.cpu.resume_next();
                    self.tf_pending = true;
                } else if val == 3 || b.first() == Some(&0xcc) {
                    self.hw_exception(0x8000_0003, pc, &[0]);
                } else if val == 0x29 { // __fastfail
                    let c = self.g(RCX);
                    self.note(format!("__fastfail({c:#x}) at {pc:#x}"));
                    self.exit_code = Some(0xC000_0409);
                    return Some(Stop::Exit);
                } else if val == 0x2d { self.hw_exception(0x8000_0003, pc + len.min(2), &[0]); }
                else { self.hw_exception(0xC000_0005, pc, &[0, u64::MAX]); }
                None
            }
            ExceptionCode::WritePerm | ExceptionCode::SelfModifyingCode if self.vm.cpu.mem.get_perm(val) & perm::IN_CODE_CACHE != 0 || code == ExceptionCode::SelfModifyingCode => {
                // Self-modifying code: allow the write, finish the instruction, then drop translated code.
                let pg = val & !0xfff;
                let pr = self.page_perm(pg);
                let _ = self.vm.cpu.mem.update_perm(pg, 0x1000, pr);
                let end = (val + 16) & !0xfff;
                if end != pg { let pr = self.page_perm(end); let _ = self.vm.cpu.mem.update_perm(end, 0x1000, pr); }
                self.smc_pending = true;
                None
            }
            ExceptionCode::ReadUnmapped | ExceptionCode::ReadPerm | ExceptionCode::ReadUninitialized => { self.hw_exception(0xC000_0005, pc, &[0, val]); None }
            ExceptionCode::WriteUnmapped | ExceptionCode::WritePerm => { self.hw_exception(0xC000_0005, pc, &[1, val]); None }
            ExceptionCode::DivisionException => { self.hw_exception(0xC000_0094, pc, &[]); None }
            ExceptionCode::InvalidInstruction => { self.hw_exception(0xC000_001D, pc, &[]); None }
            ExceptionCode::ExecUnaligned => { self.hw_exception(0xC000_0005, pc, &[8, pc]); None }
            _ => {
                let pc = self.pc();
                let dis = icicle_vm::debug::current_disasm(&mut self.vm);
                self.note(format!("unhandled emulator exception {code:?} value={val:#x} pc={pc:#x}: {dis}"));
                self.exit_code = Some(0xdead);
                Some(Stop::Exit)
            }
        }
    }

    pub fn hw_exception(&mut self, code: u32, addr: u64, params: &[u64]) {
        self.sync_mode();
        let pc = self.pc();
        let what = self.describe(pc);
        // Same fault at the same pc with almost no progress in between: the handler keeps resuming into it.
        let (lc, lp, li, n) = self.exc_last;
        let ic = self.icount();
        let n = if lc == code && lp == pc && ic - li < 100_000 { n + 1 } else { 0 };
        self.exc_last = (code, pc, ic, n);
        if n >= 1000 {
            self.note(format!("exception {code:#x} at {what} repeated 1000x with no progress; terminating"));
            self.exit_code = Some(code);
            return;
        }
        let names = if self.x86 { &GPR32[..8] } else { &GPR[..] };
        let regs: Vec<String> = (0..names.len()).map(|i| format!("{}={:x}", names[i].to_lowercase(), self.g(i))).collect();
        let dis = self.here();
        self.logln(&format!("[exception {code:#x} at {pc:#x} {what} params {params:x?}]
   {dis}
   {}", regs.join(" ")));
        crate::seh::dispatch(self, code, 0, addr, params, None);
    }

    pub fn describe(&self, a: u64) -> String {
        match self.module_at(a) { Some(i) => format!("{}+{:#x}", self.modules[i].name, a - self.modules[i].base), None => format!("{a:#x}") }
    }
}

/// Windows PAGE_* protection to icicle permissions. Pages stay readable and writable: we only
/// model the execute bit (write faults on read-only pages are not emulated).
/// icicle permission bits to xbt page permissions.
pub fn xbt_perm(p: u8) -> u8 { xbt::mem::P_R | xbt::mem::P_W | if p & perm::EXEC != 0 { xbt::mem::P_X } else { 0 } }

pub fn prot_to_perm(p: u32) -> u8 { RW | if matches!(p & 0xff, 0x10 | 0x20 | 0x40 | 0x80) { perm::EXEC } else { 0 } }

pub fn dirname(p: &str) -> String { p.rsplit_once('\\').map_or(String::new(), |(d, _)| d.to_string()) }
