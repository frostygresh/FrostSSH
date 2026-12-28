namespace FrostSSH.Core.Models;

public enum AuthMethodType
{
    Password = 0,
    PrivateKey = 1,
    Interactive = 2
}

public enum SshKeyAlgorithm
{
    Ed25519 = 0,
    Rsa2048 = 1,
    Rsa3072 = 2,
    Rsa4096 = 3,
    EcdsaP256 = 4,
    EcdsaP384 = 5,
    EcdsaP521 = 6
}

public enum TunnelType
{
    Local = 0,
    Remote = 1,
    Dynamic = 2
}

public enum TransferProtocol
{
    Scp = 0,
    Sftp = 1
}

public enum TerminalCursorStyle
{
    Block = 0,
    Bar = 1,
    Underline = 2
}

public enum HostsViewMode
{
    List = 0,
    Compact = 1,
    Tiles = 2
}

public sealed record TerminalTypeOption(string TermName, string DisplayName, string Description);

public static class TerminalTypeCatalog
{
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

    public static IReadOnlyList<string> TerminalThemes { get; } =
    [
        "Frost Dark",
        "One Dark",
        "Dracula",
        "Solarized Dark",
        "Catppuccin Mocha",
        "Frost Light"
    ];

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

