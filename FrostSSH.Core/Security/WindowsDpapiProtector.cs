using System.Security.Cryptography;
using System.Text;

namespace FrostSSH.Core.Security;

/// <summary>
/// Abstraction for protecting and unprotecting sensitive strings (passwords, private keys, passphrases).
/// </summary>
public interface IDataProtector
{
    /// <summary>Encrypts <paramref name="plaintext"/> and returns a Base64-encoded ciphertext payload.</summary>
    string Protect(string plaintext);

    /// <summary>Decrypts a Base64-encoded payload previously produced by <see cref="Protect"/>.</summary>
    string Unprotect(string protectedBase64);
}

/// <summary>
/// Encrypts secrets at rest using Windows DPAPI scoped to the current Windows user account.
/// </summary>
public sealed class WindowsDpapiProtector : IDataProtector
{
    // Application-specific entropy prevents other apps running under the same Windows user
    // from casually decrypting FrostSSH blobs without knowing this salt.
    private static readonly byte[] AdditionalEntropy =
        "FrostSSH.Vault.DPAPI.v1::7f4c9a1e-8d23-4b6f-9c12-e304a1b5c8d9"u8.ToArray();

    /// <inheritdoc />
    public string Protect(string plaintext)
    {
        if (string.IsNullOrEmpty(plaintext))
        {
            return string.Empty;
        }

        byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
        try
        {
            byte[] cipherBytes = ProtectedData.Protect(plainBytes, AdditionalEntropy, DataProtectionScope.CurrentUser);
            return Convert.ToBase64String(cipherBytes);
        }
        finally
        {
            // Wipe plaintext UTF-8 bytes from memory as soon as encryption completes.
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    /// <inheritdoc />
    public string Unprotect(string protectedBase64)
    {
        if (string.IsNullOrEmpty(protectedBase64))
        {
            return string.Empty;
        }

        byte[] cipherBytes = Convert.FromBase64String(protectedBase64);
        byte[] plainBytes = ProtectedData.Unprotect(cipherBytes, AdditionalEntropy, DataProtectionScope.CurrentUser);
        try
        {
            return Encoding.UTF8.GetString(plainBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }
}
