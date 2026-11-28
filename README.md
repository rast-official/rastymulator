# winemu

Windows x86 / x64 user-mode emulator for malware analysis. It runs a sample on an emulated CPU
with a fake Windows and a fake internet, then reports what the sample tried to contact (C2 hosts,
URLs, webhooks), what it dropped and what it touched. The sample never runs natively.

A heavy fork of [icicle-emu](https://github.com/icicle-emu/icicle-emu): its CPU crates (`emu/`)
plus a Windows layer (`winemu/`) and a sandboxed x86-to-x86 translator (`xbt/`), the default backend.

## Release

`release/winemu.exe` (with `vcruntime140.dll`) is self-contained: the x86 SLEIGH specs are built in.

```sh
winemu.exe sample.exe -o outdir
```

Flags, report format and design: [`winemu/README.md`](winemu/README.md).
Translator (xbt) design: [`xbt/DESIGN.md`](xbt/DESIGN.md).

Run it inside a VM: emulated code is sandboxed, but the sample file itself is still malware on disk.

## Build

Needs Rust stable and the MSVC build tools (Windows x64).

```sh
cd winemu
CARGO_TARGET_DIR=../emu/target cargo +stable build --release
```

Output: `emu/target/release/winemu.exe`.

## Layout

| Folder | Contents |
|---|---|
| `winemu/` | Windows layer: PE loader, SEH, API handlers, fake network, report |
| `xbt/` | Sandboxed x86-to-x86 binary translator (default CPU backend) |
| `emu/` | Heavily modified fork of [icicle-emu](https://github.com/icicle-emu/icicle-emu) (the crates winemu uses), `--cpu icicle` backend |
| `ghidra/` | x86 SLEIGH specs from [Ghidra](https://github.com/NationalSecurityAgency/ghidra), embedded at build time |
| `release/` | Prebuilt `winemu.exe` |

## Licences

icicle-emu: MIT or Apache-2.0 (`emu/LICENCE-*`). Ghidra specs: Apache-2.0 (`ghidra/LICENSE`, `ghidra/NOTICE`).
`vcruntime140.dll` is the Microsoft Visual C++ redistributable.
