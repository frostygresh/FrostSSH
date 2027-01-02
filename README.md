<p align="center">
  <img src="FrostSSH/Assets/Square150x150Logo.scale-200.png" alt="FrostSSH" width="128" height="128" />
</p>

<h1 align="center">FrostSSH</h1>

<p align="center">
  A modern Windows 11 SSH client available in two native editions — <strong>WinUI 3 (.NET 10)</strong> and <strong>Pure Rust</strong> — featuring an encrypted secrets vault, built-in OpenSSH key generator, multi-tabbed terminal emulator, dual-pane SCP/SFTP file manager, and optional SSH tunnel manager.
</p>

---

## Two Editions, One Shared Vault

FrostSSH is available in both **WinUI 3** and **Rust** editions on the [GitHub Releases](https://github.com/frostygresh/FrostSSH/releases) page (for both **x86_64** and **ARM64** Windows). Both editions can be installed side-by-side and share the exact same `%LocalAppData%\FrostSSH\vault.json` encrypted with Windows DPAPI.

| | WinUI 3 Edition (`.NET 10`) | Rust Edition (`Native`) |
| --- | --- | --- |
| **UI & Terminal** | WinUI 3 / Windows App SDK (Mica) + offline WebView2 **xterm.js** | Pure Rust **egui / eframe** (Windows 11 Fluent theme) + native **vt100** renderer |
| **SSH / SFTP / SCP** | SSH.NET + BouncyCastle | `russh` + `russh-sftp` + native SCP |
| **Runtime Dependencies** | Windows App SDK + WebView2 Runtime | **None** — single ~5 MB self-contained native binary |
| **Architectures** | `win-x64`, `win-arm64` (MSI) | `win-x64`, `win-arm64` (MSI & portable ZIP) |
| **Vault Compatibility** | Shared `%LocalAppData%\FrostSSH\vault.json` (DPAPI) | 100% compatible with WinUI 3 vault |

---

## Features

### Multi-Tabbed SSH Terminal
- **WinUI 3 edition**: Powered by **WebView2** with locally bundled, 100% offline **xterm.js** (`@xterm/xterm`, `addon-fit`, `addon-web-links`).
- **Rust edition**: Native pure-Rust **vt100** terminal renderer with full 256-color/truecolor support, streaming ANSI/CSI normalization, and pixel-perfect vector rendering for Braille, block elements, and box-drawing glyphs (`btop`, `htop`, `tmux`, `vim`, etc.).
- Supports common terminal types (`TERM`): `xterm-256color`, `xterm`, `vt100`, `vt220`, `ansi`, `screen-256color`, `tmux-256color`, `linux`, `dumb`, plus custom `TERM` values per host or globally in Settings.
- Live PTY window resizing, 6 built-in terminal themes (*Frost Dark*, *One Dark*, *Dracula*, *Solarized Dark*, *Catppuccin Mocha*, *Frost Light*), configurable monospace fonts, font size zoom (`Ctrl+`/`Ctrl-`), cursor styles, scrollback, and clipboard shortcuts (`Ctrl+Shift+C`/`V` and right-click copy/paste).
- **Host Key Verification (TOFU)** with SHA-256 fingerprint pinning and warnings if a known server's host key changes.
- **Active Session Protection** when closing the app while terminal sessions, transfers, or tunnels are active.

### Encrypted Secrets & SSH Key Vault
- Stores reusable SSH passwords, private/public keys, and optional key passphrases encrypted at rest using **Windows DPAPI (`DataProtectionScope.CurrentUser`)**.
- Secrets are bound to the current Windows user profile and stored in `%LocalAppData%\FrostSSH\vault.json` with zero plaintext secrets written to disk.
- Supports importing existing OpenSSH/PEM private keys, copying public keys in `authorized_keys` format, and exporting key pairs to disk.

### Built-in SSH Key Pair Generator
- Generate standards-compliant OpenSSH v1 key pairs directly in-app without external tools:
  - **Ed25519** (recommended default)
  - **RSA** (`2048`, `3072`, `4096` bit)
  - **ECDSA** (`NIST P-256`, `P-384`, `P-521`)
- Optional **bcrypt + AES-256-CTR** passphrase encryption, SHA-256 fingerprint calculation, direct vault storage, and optional `.key` / `.pub` file export.

### Dual-Pane SCP / SFTP File Transfer GUI
- Side-by-side local and remote file browsers with selectable **SCP** and **SFTP** transfer engines.
- Automatic SSH `ls -la` fallback directory browsing when connecting to SCP-only servers that disable the SFTP subsystem.
- Bidirectional **drag-and-drop** between local and remote panes (plus dragging files/folders directly from Windows File Explorer), recursive folder uploads/downloads, and live transfer progress.
- Right-click context menus in both panes (Open, Upload/Download, New Folder, Rename, Delete, remote `chmod`, Copy Path, Reveal in File Explorer, Refresh).
- Defaults to the user's home folder locally, with an optional custom default local SCP directory in Settings.

### Optional SSH Tunnels
- On-demand or auto-started port forwarding via any saved SSH host:
  - **Local (`-L`)**: Forward a local port to a remote destination.
  - **Remote (`-R`)**: Expose a local service on a remote host port.
  - **Dynamic (`-D`)**: Local SOCKS5 proxy tunneled through SSH.
- Live tunnel status indicators, active tunnel count badge, endpoint copy shortcut, and activity log.

### Host Management
- Quick Connect bar for ad-hoc sessions alongside searchable saved host profiles.
- Switch between **List**, **Compact List**, and **Tile** views (persisted in Settings), with one-click Terminal, SCP, Edit, and Delete actions.

---

## Repository Structure

| Path | Description |
| --- | --- |
| `FrostSSH` | WinUI 3 desktop UI (`net10.0-windows10.0.26100.0`, Mica backdrop, Fluent navigation, WebView2 xterm.js host) |
| `FrostSSH.Core` | C# models, Windows DPAPI vault, OpenSSH key generator (`bcrypt_pbkdf` + AES-256-CTR), SSH terminal session, SCP/SFTP transfer service, and tunnel manager |
| `FrostSSH.Tests` | xUnit test suite covering key generation & `SSH.NET` compatibility, DPAPI vault encryption/persistence, SCP `ls` fallback parsing, and tunnel port construction |
| `rust/crates/frostssh-app` | Pure Rust native desktop UI (`egui`/`eframe` Fluent Design UI, `vt100` terminal widget, embedded icon & version resources) |
| `rust/crates/frostssh-core` | Pure Rust SSH2/SFTP/SCP/tunnel engine (`russh`), OpenSSH key generator, DPAPI-compatible vault, and unit tests |
| `Installer` | WiX v5 MSI installer definitions and PowerShell build scripts for both WinUI 3 and Rust (`win-x64` & `win-arm64`) |

---

## Tech Stack

### WinUI 3 Edition
- **.NET 10** & **WinUI 3 / Windows App SDK**
- **[SSH.NET](https://github.com/sshnet/SSH.NET)** — SSH2, PTY ShellStream, SCP, SFTP, and Port Forwarding
- **[BouncyCastle.Cryptography](https://www.bouncycastle.org/)** — Ed25519 key generation and AES-256-CTR encryption
- **[xterm.js](https://xtermjs.org/)** (bundled locally in `FrostSSH/Assets/Terminal/`)
- **Windows DPAPI** (`System.Security.Cryptography.ProtectedData`)

### Rust Edition
- **Rust** & **[egui / eframe](https://github.com/emilk/egui)** — Native GPU-accelerated Fluent-styled desktop UI
- **[russh](https://github.com/Eugeny/russh)** & **`russh-sftp`** — Async pure-Rust SSH2, PTY shell, SFTP, native SCP, and port forwarding (`-L`, `-R`, `-D` SOCKS5)
- **[vt100](https://github.com/doy/vt100-rust)** — Terminal emulation with custom ANSI/CSI normalizer and vector glyph rendering
- **RustCrypto** (`ed25519-dalek`, `rsa`, `p256`, `p384`, `p521`, `bcrypt-pbkdf`, `aes`, `ctr`) — Built-in OpenSSH v1 key generation
- **Windows DPAPI** (`windows-sys` `CryptProtectData` / `CryptUnprotectData`) — Byte-compatible with the WinUI 3 vault

---

## Getting Started

### Prebuilt Downloads
Download ready-to-install Windows `.msi` installers (and portable `.zip` archives for the Rust edition) for both **x86_64** and **ARM64** from the [GitHub Releases](https://github.com/frostygresh/FrostSSH/releases) page.

---

### Building the Rust Edition

#### Prerequisites
- Windows 10 or Windows 11 (`x86_64` or `ARM64`)
- [Rust toolchain](https://rustup.rs/) (`stable-x86_64-pc-windows-msvc` or `stable-aarch64-pc-windows-msvc`)
- Visual Studio / MSVC Build Tools (add *MSVC Build Tools for ARM64/ARM64EC* and `rustup target add aarch64-pc-windows-msvc` to cross-compile ARM64 on x64)

#### Build & Run
```powershell
cargo run --manifest-path rust\Cargo.toml --release --bin frostssh
```

#### Run Tests
```powershell
cargo test --manifest-path rust\Cargo.toml
```

#### Build Windows MSI Installer & Portable ZIP (`x64`, `arm64`, or `all`)
```powershell
dotnet tool restore
.\Installer\build-rust-installer.ps1 -Version 1.0.10 -Arch all
```

---

### Building the WinUI 3 Edition

#### Prerequisites
- Windows 10 (build 17763+) or Windows 11
- [.NET 10 SDK](https://dotnet.microsoft.com/) (or Visual Studio with the Windows application development workload)
- Microsoft Edge WebView2 Runtime (pre-installed on Windows 11)

#### Build
```powershell
dotnet build FrostSSH/FrostSSH.csproj -p:Platform=x64
```

#### Run
Open `FrostSSH.slnx` in Visual Studio (`FrostSSH` startup project, `x64` platform) and press **F5**, or run from the CLI:
```powershell
dotnet run --project FrostSSH/FrostSSH.csproj -p:Platform=x64
```

#### Run Tests
```powershell
dotnet test FrostSSH.Tests/FrostSSH.Tests.csproj
```

#### Build Windows Installers (`x86_64` & `ARM64`)
```powershell
dotnet tool restore
.\Installer\build-installers.ps1 -Version 1.0.0
```

---

## Code Signing

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/). See [SIGNING_POLICY.md](SIGNING_POLICY.md) for the full code signing and privacy policy.

---

## License

FrostSSH is free software licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE) for the full license text.


