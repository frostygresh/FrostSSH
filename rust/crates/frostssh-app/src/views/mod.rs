//! Top-level navigation views for the FrostSSH desktop application.
//!
//! Each submodule renders one page of the application's navigation shell,
//! mirroring the corresponding WinUI 3 `NavigationView` pages (`HostsPage`,
//! `TerminalPage`, `ScpPage`, `TunnelsPage`, `SecretsPage`, `SettingsPage`,
//! and `AboutPage`). Every view exposes a `show(...)` immediate-mode entry
//! point invoked from `FrostSshApp`.

/// Application information, license, feature summary, and vault path page.
pub mod about;
/// Quick Connect bar and saved SSH host gallery (List, Compact, and Tiles views).
pub mod hosts;
/// Dual-pane SCP / SFTP file transfer browser with drag-and-drop and progress tracking.
pub mod scp;
/// Windows DPAPI encrypted vault manager for SSH key pairs and stored passwords.
pub mod secrets;
/// Terminal appearance, connection defaults, app theme, and Known Hosts settings page.
pub mod settings;
/// Multi-tabbed SSH terminal workspace with session toolbar and VT100/ANSI canvas.
pub mod terminal;
/// Local (`-L`), Remote (`-R`), and Dynamic SOCKS5 (`-D`) SSH port forwarding manager.
pub mod tunnels;
