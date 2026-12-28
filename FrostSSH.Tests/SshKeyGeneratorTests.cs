using System.Text;
using FrostSSH.Core.Models;
using FrostSSH.Core.Services;
using Renci.SshNet;
using Xunit;

namespace FrostSSH.Tests;

/// <summary>
/// Unit tests verifying OpenSSH v1 key generation (Ed25519, RSA, ECDSA) with and without
/// bcrypt + AES-256-CTR passphrase encryption against SSH.NET's <see cref="PrivateKeyFile"/> parser.
/// </summary>
public sealed class SshKeyGeneratorTests
{
    private readonly SshKeyGeneratorService _generator = new();

    [Theory]
    [InlineData(SshKeyAlgorithm.Ed25519, "ssh-ed25519")]
    [InlineData(SshKeyAlgorithm.Rsa2048, "ssh-rsa")]
    [InlineData(SshKeyAlgorithm.EcdsaP256, "ecdsa-sha2-nistp256")]
    [InlineData(SshKeyAlgorithm.EcdsaP384, "ecdsa-sha2-nistp384")]
    [InlineData(SshKeyAlgorithm.EcdsaP521, "ecdsa-sha2-nistp521")]
    public void Generate_UnencryptedKey_LoadsCleanlyInSshNet(SshKeyAlgorithm algorithm, string expectedPrefix)
    {
        GeneratedSshKeyPair pair = _generator.Generate(algorithm, comment: "test@frostssh");

        Assert.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----", pair.PrivateKeyOpenSsh);
        Assert.Contains("-----END OPENSSH PRIVATE KEY-----", pair.PrivateKeyOpenSsh);
        Assert.StartsWith(expectedPrefix + " ", pair.PublicKeyOpenSsh);
        Assert.EndsWith(" test@frostssh", pair.PublicKeyOpenSsh);
        Assert.StartsWith("SHA256:", pair.FingerprintSha256);
        Assert.False(pair.HasPassphrase);

        // Verify SSH.NET can load the generated private key directly
        using var ms = new MemoryStream(Encoding.UTF8.GetBytes(pair.PrivateKeyOpenSsh));
        using var pkf = new PrivateKeyFile(ms);
        Assert.NotEmpty(pkf.HostKeyAlgorithms);

        // Verify inspect/import yields the exact same SHA-256 fingerprint
        ImportedSshKeyInfo imported = _generator.InspectAndValidatePrivateKey(pair.PrivateKeyOpenSsh);
        Assert.Equal(pair.FingerprintSha256, imported.FingerprintSha256);
    }

    [Theory]
    [InlineData(SshKeyAlgorithm.Ed25519)]
    [InlineData(SshKeyAlgorithm.Rsa2048)]
    [InlineData(SshKeyAlgorithm.EcdsaP256)]
    public void Generate_PassphraseEncryptedKey_DecryptsWithCorrectPassphraseAndRejectsWrong(SshKeyAlgorithm algorithm)
    {
        const string passphrase = "CorrectHorseBatteryStaple!42";
        GeneratedSshKeyPair pair = _generator.Generate(algorithm, comment: "enc@frostssh", passphrase: passphrase);

        Assert.True(pair.HasPassphrase);
        Assert.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----", pair.PrivateKeyOpenSsh);

        // Correct passphrase succeeds and yields identical fingerprint
        ImportedSshKeyInfo imported = _generator.InspectAndValidatePrivateKey(pair.PrivateKeyOpenSsh, passphrase);
        Assert.Equal(pair.FingerprintSha256, imported.FingerprintSha256);
        Assert.True(imported.HasPassphrase);

        // Wrong passphrase must fail
        Assert.ThrowsAny<Exception>(() =>
            _generator.InspectAndValidatePrivateKey(pair.PrivateKeyOpenSsh, "WrongPassphrase!"));

        // Missing passphrase must fail
        Assert.ThrowsAny<Exception>(() =>
            _generator.InspectAndValidatePrivateKey(pair.PrivateKeyOpenSsh, passphrase: null));
    }
}

