# FrostSSH (Rust Edition)

A 100% pure-Rust native port of **FrostSSH** built with **`egui`/`eframe`**, **`russh`**, **`russh-sftp`**, **`ssh-key`**, **`vt100`**, and **Windows DPAPI** (`windows-sys`).

No WebView2 or Node.js runtime is required — the entire app compiles to a single native binary (`frostssh.exe`) while remaining **100% vault-compatible** with the C# WinUI 3 FrostSSH `%LocalAppData%\FrostSSH\vault.json` format and Windows DPAPI encryption entropy.

## Workspace Layout

| Crate | Description |
| --- | --- |
| `crates/frostssh-core` | Vault models (PascalCase JSON compatible with C# `vault.json`), Windows DPAPI protector, OpenSSH v1 key generator & importer (`Ed25519`, `RSA 2048/3072/4096`, `ECDSA P-256/P-384/P-521` with bcrypt + AES-256-CTR), async SSH2 client (`russh`), interactive PTY terminal session, dual-engine SCP/SFTP transfer service (including `LC_ALL=C ls -la` fallback), and SSH tunnel manager (`-L`, `-R`, `-D` SOCKS5) |
| `crates/frostssh-app` | Native `egui`/`eframe` desktop GUI with multi-tabbed VT100/ANSI/256-color/TrueColor terminal emulator, 6 built-in terminal themes, Hosts gallery (Quick Connect + List/Compact/Tiles), dual-pane SCP/SFTP browser with drag-and-drop & context menus, Tunnels manager + activity log, Secrets & Keys vault UI, Settings + TOFU Known Hosts, and About page |

## Build & Run

From a Visual Studio Developer Command Prompt (or PowerShell with MSVC `link.exe` on `PATH`):

```powershell
cd rust
cargo run --release --bin frostssh
```

## Run Tests

```powershell
cd rust
cargo test --workspace
```

## Build Windows MSI Installer

Uses the repository's WiX Toolset v5 (`dotnet tool restore` if not yet restored):

```powershell
.\Installer\build-rust-installer.ps1 -Version 1.0.0
```

This builds an optimized release binary (with the FrostSSH icon and Windows version metadata embedded) and outputs `artifacts\FrostSSH-Rust-v1.0.0-win-x64.msi`. Pass `-Arch arm64` or `-Arch all` if the `aarch64-pc-windows-msvc` Rust target is installed.
