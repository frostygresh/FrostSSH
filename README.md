<p align="center">
  <img src="FrostSSH/Assets/Square150x150Logo.scale-200.png" alt="FrostSSH" width="128" height="128" />
</p>

<h1 align="center">FrostSSH</h1>

<p align="center">
  A modern Windows 11 <strong>WinUI 3</strong> SSH client featuring an encrypted secrets vault, built-in OpenSSH key generator, multi-tabbed terminal emulator, dual-pane SCP/SFTP file manager, and optional SSH tunnel manager.
</p>

---

## Features

### Multi-Tabbed SSH Terminal
- Powered by **WebView2** with locally bundled, 100% offline **xterm.js** (`@xterm/xterm`, `addon-fit`, `addon-web-links`).
- Supports common terminal types (`TERM`): `xterm-256color`, `xterm`, `vt100`, `vt220`, `ansi`, `screen-256color`, `tmux-256color`, `linux`, `dumb`, plus custom `TERM` values per host or globally in Settings.
- Live PTY window resizing, 6 built-in terminal themes (*Frost Dark*, *One Dark*, *Dracula*, *Solarized Dark*, *Catppuccin Mocha*, *Frost Light*), configurable monospace fonts, font size zoom (`Ctrl+`/`Ctrl-`), cursor styles, scrollback, and clipboard shortcuts (`Ctrl+Shift+C`/`V` and right-click copy/paste).
- **Host Key Verification (TOFU)** with SHA-256 fingerprint pinning and warnings if a known server's host key changes.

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

## Solution Structure

| Project | Description |
| --- | --- |
| `FrostSSH` | WinUI 3 desktop UI (`net10.0-windows10.0.26100.0`, Mica backdrop, Fluent navigation, WebView2 xterm.js host) |
| `FrostSSH.Core` | Models, Windows DPAPI vault, OpenSSH key generator (`bcrypt_pbkdf` + AES-256-CTR), SSH terminal session, SCP/SFTP transfer service, and tunnel manager |
| `FrostSSH.Tests` | xUnit test suite covering key generation & `SSH.NET` compatibility, DPAPI vault encryption/persistence, SCP `ls` fallback parsing, and tunnel port construction |

---

## Tech Stack

- **.NET 10** & **WinUI 3 / Windows App SDK**
- **[SSH.NET](https://github.com/sshnet/SSH.NET)** — SSH2, PTY ShellStream, SCP, SFTP, and Port Forwarding
- **[BouncyCastle.Cryptography](https://www.bouncycastle.org/)** — Ed25519 key generation and AES-256-CTR encryption
- **[xterm.js](https://xtermjs.org/)** (bundled locally in `FrostSSH/Assets/Terminal/`)
- **Windows DPAPI** (`System.Security.Cryptography.ProtectedData`)

---

## Getting Started

### Prerequisites
- Windows 10 (build 17763+) or Windows 11
- [.NET 10 SDK](https://dotnet.microsoft.com/) (or Visual Studio with the Windows application development workload)
- Microsoft Edge WebView2 Runtime (pre-installed on Windows 11)

### Build
```powershell
dotnet build FrostSSH/FrostSSH.csproj -p:Platform=x64
```

### Run
Open `FrostSSH.slnx` in Visual Studio (`FrostSSH` startup project, `x64` platform) and press **F5**, or run from the CLI:
```powershell
dotnet run --project FrostSSH/FrostSSH.csproj -p:Platform=x64
```

### Run Tests
```powershell
dotnet test FrostSSH.Tests/FrostSSH.Tests.csproj
```

### Build Windows Installers (x86_64 & ARM64)
```powershell
dotnet tool restore
.\Installer\build-installers.ps1 -Version 1.0.0
```

---

## License

FrostSSH is free software licensed under the **GNU General Public License v3.0 (GPL-3.0)**. See [LICENSE](LICENSE) for the full license text.


