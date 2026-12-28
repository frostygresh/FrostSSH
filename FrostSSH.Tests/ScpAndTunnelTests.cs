using FrostSSH.Core.Models;
using FrostSSH.Core.Services;
using Renci.SshNet;
using Xunit;

namespace FrostSSH.Tests;

/// <summary>
/// Unit tests covering POSIX <c>ls -la</c> fallback parsing, remote/local SCP path resolution,
/// SSH.NET forwarded-port construction, and common <c>TERM</c> catalog completeness.
/// </summary>
public sealed class ScpAndTunnelTests
{
    [Fact]
    public void RemoteLsParser_ParsesPosixLsOutput_Correctly()
    {
        const string sampleOutput = """
            total 24
            drwxr-xr-x 4 user group 4096 Jan 10 12:30 .
            drwxr-xr-x 3 root root  4096 Jan  1 00:00 ..
            drwxr-xr-x 2 user group 4096 Feb 14 09:15 configs
            -rw-r--r-- 1 user group 1024 Mar  3 18:22 deploy script.sh
            lrwxrwxrwx 1 user group   11 Mar  4 10:00 current -> releases/v2
            """;

        IReadOnlyList<RemoteFileEntry> entries = RemoteLsParser.Parse(sampleOutput, "/home/user");

        Assert.Equal(3, entries.Count);

        // Directories sorted first
        Assert.Equal("configs", entries[0].Name);
        Assert.True(entries[0].IsDirectory);
        Assert.Equal("/home/user/configs", entries[0].FullPath);

        Assert.Equal("current", entries[1].Name);
        Assert.False(entries[1].IsDirectory);
        Assert.Equal("/home/user/current", entries[1].FullPath);

        Assert.Equal("deploy script.sh", entries[2].Name);
        Assert.Equal(1024, entries[2].SizeBytes);
        Assert.Equal("-rw-r--r--", entries[2].Permissions);
    }

    [Fact]
    public void RemotePathHelpers_HandleRootAndNestedPaths()
    {
        Assert.Equal("/var/log", ScpTransferService.CombineRemotePath("/var", "log"));
        Assert.Equal("/etc", ScpTransferService.CombineRemotePath("/", "etc"));
        Assert.Equal("/var", ScpTransferService.GetParentRemotePath("/var/log"));
        Assert.Equal("/", ScpTransferService.GetParentRemotePath("/var"));
        Assert.Equal("/", ScpTransferService.GetParentRemotePath("/"));
    }

    [Fact]
    public void TunnelManager_BuildsAllThreeForwardedPortTypes()
    {
        var local = new TunnelProfile
        {
            Type = TunnelType.Local,
            LocalBindAddress = "127.0.0.1",
            LocalPort = 5432,
            RemoteHost = "db.internal",
            RemotePort = 5432
        };
        using ForwardedPort localPort = TunnelManagerService.BuildForwardedPort(local);
        var typedLocal = Assert.IsType<ForwardedPortLocal>(localPort);
        Assert.Equal("127.0.0.1", typedLocal.BoundHost);
        Assert.Equal(5432u, typedLocal.BoundPort);
        Assert.Equal("db.internal", typedLocal.Host);
        Assert.Equal(5432u, typedLocal.Port);

        var remote = new TunnelProfile
        {
            Type = TunnelType.Remote,
            LocalBindAddress = "127.0.0.1",
            LocalPort = 3000,
            RemoteHost = "0.0.0.0",
            RemotePort = 8080
        };
        using ForwardedPort remotePort = TunnelManagerService.BuildForwardedPort(remote);
        var typedRemote = Assert.IsType<ForwardedPortRemote>(remotePort);
        Assert.Equal(8080u, typedRemote.BoundPort);
        Assert.Equal(3000u, typedRemote.Port);

        var dynamic = new TunnelProfile
        {
            Type = TunnelType.Dynamic,
            LocalBindAddress = "127.0.0.1",
            LocalPort = 1080
        };
        using ForwardedPort dynamicPort = TunnelManagerService.BuildForwardedPort(dynamic);
        var typedDyn = Assert.IsType<ForwardedPortDynamic>(dynamicPort);
        Assert.Equal("127.0.0.1", typedDyn.BoundHost);
        Assert.Equal(1080u, typedDyn.BoundPort);
    }

    [Fact]
    public void ResolveDefaultLocalDirectory_FallsBackToUserProfile_OrUsesConfiguredFolder()
    {
        string userHome = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.Equal(userHome, ScpTransferService.ResolveDefaultLocalDirectory(null));
        Assert.Equal(userHome, ScpTransferService.ResolveDefaultLocalDirectory("   "));
        Assert.Equal(userHome, ScpTransferService.ResolveDefaultLocalDirectory(@"Z:\Definitely\DoesNotExist_99999"));

        string tempPath = Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar);
        Assert.Equal(Path.GetFullPath(tempPath), ScpTransferService.ResolveDefaultLocalDirectory(tempPath));
    }

    [Fact]
    public void TerminalTypeCatalog_IncludesCommonTerminalTypes()
    {
        var names = TerminalTypeCatalog.CommonTypes.Select(t => t.TermName).ToHashSet();
        Assert.Contains("xterm-256color", names);
        Assert.Contains("xterm", names);
        Assert.Contains("vt100", names);
        Assert.Contains("vt220", names);
        Assert.Contains("ansi", names);
        Assert.Contains("screen-256color", names);
        Assert.Contains("tmux-256color", names);
        Assert.Contains("linux", names);
        Assert.Contains("dumb", names);
    }
}

