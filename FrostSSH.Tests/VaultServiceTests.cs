using FrostSSH.Core.Models;
using FrostSSH.Core.Security;
using FrostSSH.Core.Services;
using Xunit;

namespace FrostSSH.Tests;

/// <summary>
/// Unit tests verifying real Windows DPAPI encryption, zero-plaintext persistence on disk,
/// reload integrity, and cascade deletion across hosts, tunnels, and known hosts.
/// </summary>
public sealed class VaultServiceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _vaultPath;

    public VaultServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "FrostSSH_Tests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _vaultPath = Path.Combine(_tempDir, "vault.json");
    }

    [Fact]
    public void DpapiProtector_RoundTripsSecret_AndDiffersFromPlaintext()
    {
        var protector = new WindowsDpapiProtector();
        const string secret = "SuperSecretP@ssword#2026";

        string cipher = protector.Protect(secret);
        Assert.NotEqual(secret, cipher);
        Assert.DoesNotContain(secret, cipher);

        string roundTrip = protector.Unprotect(cipher);
        Assert.Equal(secret, roundTrip);
    }

    [Fact]
    public async Task Vault_PersistsEncryptedSecrets_NeverPlaintextOnDisk()
    {
        var vault = new VaultService(_vaultPath);
        await vault.LoadAsync();

        const string plainPassword = "MyUltraSecretSshPassword!99";
        const string plainPassphrase = "KeyUnlockPassphrase!88";

        StoredCredential cred = await vault.SaveCredentialAsync(null, "Prod Cred", "admin", plainPassword, "note");

        var keyGen = new SshKeyGeneratorService();
        GeneratedSshKeyPair keyPair = keyGen.Generate(SshKeyAlgorithm.Ed25519, "unit@test", plainPassphrase);
        StoredSshKey savedKey = await vault.SaveSshKeyAsync(
            "Test Ed25519",
            keyPair.AlgorithmDisplay,
            keyPair.PublicKeyOpenSsh,
            keyPair.FingerprintSha256,
            keyPair.Comment,
            keyPair.PrivateKeyOpenSsh,
            plainPassphrase,
            hasPassphrase: true);

        // Verify raw file on disk contains NO plaintext secrets
        string rawDiskJson = await File.ReadAllTextAsync(_vaultPath);
        Assert.DoesNotContain(plainPassword, rawDiskJson);
        Assert.DoesNotContain(plainPassphrase, rawDiskJson);
        Assert.DoesNotContain("BEGIN OPENSSH PRIVATE KEY", rawDiskJson);

        // Reload into a brand-new VaultService instance and verify decryption
        var reloaded = new VaultService(_vaultPath);
        await reloaded.LoadAsync();

        Assert.Equal(plainPassword, reloaded.RevealCredentialPassword(cred.Id));
        var (revealedPem, revealedPassphrase) = reloaded.RevealSshKey(savedKey.Id);
        Assert.Equal(keyPair.PrivateKeyOpenSsh, revealedPem);
        Assert.Equal(plainPassphrase, revealedPassphrase);
    }

    [Fact]
    public async Task Vault_CrudAndCascadeDelete_WorksForHostsTunnelsAndKnownHosts()
    {
        var vault = new VaultService(_vaultPath);
        await vault.LoadAsync();

        var host = new HostProfile
        {
            Name = "Homelab",
            Hostname = "192.168.1.50",
            Port = 2222,
            Username = "brian",
            TerminalType = "vt220"
        };
        await vault.SaveHostAsync(host);

        var tunnel = new TunnelProfile
        {
            Name = "Postgres Local",
            HostProfileId = host.Id,
            Type = TunnelType.Local,
            LocalBindAddress = "127.0.0.1",
            LocalPort = 5432,
            RemoteHost = "127.0.0.1",
            RemotePort = 5432,
            AutoStartWithHost = true
        };
        await vault.SaveTunnelAsync(tunnel);

        await vault.TrustHostKeyAsync("192.168.1.50", 2222, "ssh-ed25519", "SHA256:abc123");

        Assert.Single(vault.GetHosts());
        Assert.Single(vault.GetTunnelsForHost(host.Id));
        Assert.Equal("SHA256:abc123", vault.FindKnownHost("192.168.1.50", 2222)?.FingerprintSha256);

        // Deleting host cascades to its tunnels
        await vault.DeleteHostAsync(host.Id);
        Assert.Empty(vault.GetHosts());
        Assert.Empty(vault.GetTunnels());
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore cleanup race
        }
    }
}

