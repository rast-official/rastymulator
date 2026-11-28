//! Embeds the x86 SLEIGH spec files (icicle compiles them at startup) so winemu.exe runs
//! without a Ghidra folder. Source: $GHIDRA_SRC at build time, else ../ghidra.
use std::{env, fs, path::PathBuf};

const LANG: &str = "Ghidra/Processors/x86/data/languages";

fn main() {
    println!("cargo:rerun-if-env-changed=GHIDRA_SRC");
    let root = env::var_os("GHIDRA_SRC").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../ghidra"));
    let dir = root.join(LANG);
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("SLEIGH specs not found at {}: {e} (set GHIDRA_SRC)", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file()).collect();
    files.sort();
    // FNV-1a over names + contents: names the extraction dir, so a spec change never reuses stale files.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut out = String::from("pub const FILES: &[(&str, &[u8])] = &[\n");
    for p in &files {
        let name = p.file_name().unwrap().to_str().unwrap();
        for b in name.bytes().chain(fs::read(p).unwrap()) { h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3); }
        out += &format!("    ({:?}, include_bytes!({:?})),\n", format!("{LANG}/{name}"), fs::canonicalize(p).unwrap());
    }
    out += &format!("];\npub const HASH: u64 = {h:#x};\n");
    fs::write(PathBuf::from(env::var("OUT_DIR").unwrap()).join("sleigh_files.rs"), out).unwrap();
}
