namespace FrostSSH.Core.Models;

/// <summary>
/// Supported SSH authentication methods for a saved host profile.
/// </summary>
public enum AuthMethodType
{
    /// <summary>Authenticate with a password stored in the encrypted vault.</summary>
    Password = 0,
    /// <summary>Authenticate with an SSH private key stored in the encrypted vault.</summary>
    PrivateKey = 1,
    /// <summary>Prompt the user interactively for credentials on each connection.</summary>
    Interactive = 2
}

/// <summary>
/// Supported asymmetric key algorithms for generating OpenSSH key pairs.
/// </summary>
public enum SshKeyAlgorithm
{
    /// <summary>Edwards-curve Ed25519 (fast, compact, recommended default).</summary>
    Ed25519 = 0,
    /// <summary>2048-bit RSA key.</summary>
    Rsa2048 = 1,
    /// <summary>3072-bit RSA key.</summary>
    Rsa3072 = 2,
    /// <summary>4096-bit RSA key.</summary>
    Rsa4096 = 3,
    /// <summary>ECDSA on NIST P-256 curve.</summary>
    EcdsaP256 = 4,
    /// <summary>ECDSA on NIST P-384 curve.</summary>
    EcdsaP384 = 5,
    /// <summary>ECDSA on NIST P-521 curve.</summary>
    EcdsaP521 = 6
}

/// <summary>
/// SSH port-forwarding tunnel direction.
/// </summary>
public enum TunnelType
{
    /// <summary>Local port forwarding (<c>-L</c>): binds locally and forwards to a remote host/port.</summary>
    Local = 0,
    /// <summary>Remote port forwarding (<c>-R</c>): binds on the SSH server and forwards back to a local host/port.</summary>
    Remote = 1,
    /// <summary>Dynamic port forwarding (<c>-D</c>): exposes a local SOCKS5 proxy over SSH.</summary>
    Dynamic = 2
}

/// <summary>
/// File transfer engine used by the dual-pane file manager.
/// </summary>
public enum TransferProtocol
{
    /// <summary>Secure Copy Protocol (SCP).</summary>
    Scp = 0,
    /// <summary>SSH File Transfer Protocol (SFTP).</summary>
    Sftp = 1
}

/// <summary>
/// Visual cursor shape rendered inside xterm.js.
/// </summary>
public enum TerminalCursorStyle
{
    /// <summary>Solid rectangular block cursor.</summary>
    Block = 0,
    /// <summary>Vertical thin bar cursor.</summary>
    Bar = 1,
    /// <summary>Horizontal underline cursor.</summary>
    Underline = 2
}

/// <summary>
/// Display layout mode for the saved hosts gallery.
/// </summary>
public enum HostsViewMode
{
    /// <summary>Detailed full-width host cards.</summary>
    List = 0,
    /// <summary>Dense single-row host list.</summary>
    Compact = 1,
    /// <summary>Responsive wrapping tile grid.</summary>
    Tiles = 2
}

/// <summary>
/// Metadata describing a standard <c>TERM</c> environment identifier.
/// </summary>
/// <param name="TermName">The exact <c>TERM</c> value negotiated with the remote PTY.</param>
/// <param name="DisplayName">Human-readable label shown in selectors.</param>
/// <param name="Description">Short summary of terminal capabilities.</param>
public sealed record TerminalTypeOption(string TermName, string DisplayName, string Description);

/// <summary>
/// Built-in catalogs of common terminal types, color themes, and monospace fonts.
/// </summary>
public static class TerminalTypeCatalog
{
    /// <summary>Common <c>TERM</c> types supported across Linux, BSD, macOS, and network appliances.</summary>
    public static IReadOnlyList<TerminalTypeOption> CommonTypes { get; } =
    [
        new("xterm-256color", "xterm-256color (Recommended)", "Modern XTerm with 256-color & truecolor support"),
        new("xterm", "xterm", "Classic XTerm emulation (16 colors)"),
        new("vt100", "vt100", "DEC VT100 standard — widely supported on legacy & network devices"),
        new("vt220", "vt220", "DEC VT220 — extended function keys & character sets"),
        new("ansi", "ansi", "Standard ANSI terminal escape sequences"),
        new("screen-256color", "screen-256color", "GNU Screen compatible 256-color terminal"),
        new("tmux-256color", "tmux-256color", "tmux multiplexer compatible 256-color terminal"),
        new("linux", "linux", "Linux virtual console emulation"),
        new("dumb", "dumb", "Minimal plain-text terminal without escape sequence capabilities")
    ];

    /// <summary>Color theme names matching the palettes defined in <c>Assets/Terminal/terminal.html</c>.</summary>
    public static IReadOnlyList<string> TerminalThemes { get; } =
    [
        "Frost Dark",
        "One Dark",
        "Dracula",
        "Solarized Dark",
        "Catppuccin Mocha",
        "Frost Light"
    ];

    /// <summary>Recommended monospace fonts available on Windows for terminal rendering.</summary>
    public static IReadOnlyList<string> MonospaceFonts { get; } =
    [
        "Cascadia Mono",
        "Cascadia Code",
        "Consolas",
        "JetBrains Mono",
        "Fira Code",
        "Courier New"
    ];
}
