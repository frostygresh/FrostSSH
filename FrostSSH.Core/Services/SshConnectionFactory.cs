using System.Security.Cryptography;
using System.Text;
using FrostSSH.Core.Models;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace FrostSSH.Core.Services;

/// <summary>
/// Host key metadata presented to the user during Trust-On-First-Use (TOFU) verification or key-change warnings.
/// </summary>
public sealed record HostKeyPromptInfo(
    string Hostname,
    int Port,
    string Algorithm,
    string FingerprintSha256,
    bool IsKeyChanged,
    string? PreviousFingerprintSha256);

/// <summary>
/// Ephemeral credentials supplied interactively at connect time (held only in memory, never written to disk).
/// </summary>
public sealed record RuntimeCredentials(
    string? Password = null,
    string? KeyPassphrase = null);

/// <summary>
/// Async callback invoked when a remote server presents an unknown or changed SSH host key.
/// </summary>
public delegate Task<bool> HostKeyApprovalCallback(HostKeyPromptInfo info);

/// <summary>
/// Constructs SSH.NET <see cref="ConnectionInfo"/> instances from saved <see cref="HostProfile"/> definitions,
/// decrypting vault secrets in memory and attaching TOFU host-key verification handlers.
/// </summary>
public sealed class SshConnectionFactory
{
    private readonly VaultService _vault;

    public SshConnectionFactory(VaultService vault)
    {
        _vault = vault;
    }

    /// <summary>
    /// Builds an SSH.NET <see cref="ConnectionInfo"/> using either the host's linked vault key/password
    /// or interactively supplied <paramref name="runtimeCreds"/>.
    /// </summary>
    public ConnectionInfo CreateConnectionInfo(HostProfile host, RuntimeCredentials? runtimeCreds = null)
    {
        if (string.IsNullOrWhiteSpace(host.Hostname))
        {
            throw new ArgumentException("Hostname cannot be empty.", nameof(host));
        }

        string username = host.Username.Trim();
        var authMethods = new List<AuthenticationMethod>();

        if (host.AuthMethod == AuthMethodType.PrivateKey && host.SshKeyId.HasValue)
        {
            var (privateKeyPem, vaultPassphrase) = _vault.RevealSshKey(host.SshKeyId.Value);
            string? effectivePassphrase = runtimeCreds?.KeyPassphrase ?? vaultPassphrase;

            byte[] keyBytes = Encoding.UTF8.GetBytes(privateKeyPem);
            using var keyStream = new MemoryStream(keyBytes);
            PrivateKeyFile keyFile = string.IsNullOrEmpty(effectivePassphrase)
                ? new PrivateKeyFile(keyStream)
                : new PrivateKeyFile(keyStream, effectivePassphrase);

            CryptographicOperations.ZeroMemory(keyBytes);
            authMethods.Add(new PrivateKeyAuthenticationMethod(username, keyFile));
        }
        else
        {
            string? password = runtimeCreds?.Password;
            if (password is null && host.AuthMethod == AuthMethodType.Password && host.CredentialId.HasValue)
            {
                password = _vault.RevealCredentialPassword(host.CredentialId.Value);
                if (string.IsNullOrWhiteSpace(username))
                {
                    username = _vault.GetCredential(host.CredentialId.Value)?.Username ?? string.Empty;
                }
            }

            if (password is not null)
            {
                // Register both Password and Keyboard-Interactive methods because many modern
                // Linux/BSD/macOS OpenSSH servers disable plain password auth in favor of PAM kbd-interactive.
                authMethods.Add(new PasswordAuthenticationMethod(username, password));

                var kbdInteractive = new KeyboardInteractiveAuthenticationMethod(username);
                string capturedPassword = password;
                kbdInteractive.AuthenticationPrompt += (_, e) =>
                {
                    foreach (AuthenticationPrompt prompt in e.Prompts)
                    {
                        prompt.Response = capturedPassword;
                    }
                };
                authMethods.Add(kbdInteractive);
            }
        }

        if (authMethods.Count == 0)
        {
            throw new InvalidOperationException(
                "No credentials or SSH key available for this host. Configure authentication or enter a password.");
        }

        var info = new ConnectionInfo(host.Hostname.Trim(), host.Port, username, authMethods.ToArray())
        {
            Timeout = TimeSpan.FromSeconds(20)
        };
        return info;
    }

    /// <summary>
    /// Subscribes to <see cref="BaseClient.HostKeyReceived"/> to validate the server's SHA-256 fingerprint
    /// against <see cref="VaultService"/> known hosts and prompt via <paramref name="approvalCallback"/> when needed.
    /// </summary>
    public void AttachHostKeyVerification(
        BaseClient client,
        HostProfile host,
        HostKeyApprovalCallback? approvalCallback)
    {
        client.HostKeyReceived += (_, e) =>
        {
            string fingerprint = "SHA256:" + Convert.ToBase64String(SHA256.HashData(e.HostKey)).TrimEnd('=');
            AppSettings settings = _vault.GetSettings();
            KnownHostEntry? known = _vault.FindKnownHost(host.Hostname, host.Port);

            if (known is not null &&
                string.Equals(known.FingerprintSha256, fingerprint, StringComparison.Ordinal))
            {
                e.CanTrust = true;
                return;
            }

            if (!settings.StrictHostKeyChecking && known is null)
            {
                e.CanTrust = true;
                _ = _vault.TrustHostKeyAsync(host.Hostname, host.Port, e.HostKeyName, fingerprint);
                return;
            }

            if (approvalCallback is null)
            {
                e.CanTrust = false;
                return;
            }

            var promptInfo = new HostKeyPromptInfo(
                host.Hostname,
                host.Port,
                e.HostKeyName,
                fingerprint,
                IsKeyChanged: known is not null,
                PreviousFingerprintSha256: known?.FingerprintSha256);

            bool approved = approvalCallback(promptInfo).GetAwaiter().GetResult();
            e.CanTrust = approved;
            if (approved)
            {
                _vault.TrustHostKeyAsync(host.Hostname, host.Port, e.HostKeyName, fingerprint)
                    .GetAwaiter().GetResult();
            }
        };
    }

    /// <summary>Returns <see langword="true"/> when the UI must prompt the user for an SSH password before connecting.</summary>
    public bool NeedsRuntimePassword(HostProfile host)
    {
        if (host.AuthMethod == AuthMethodType.Interactive)
        {
            return true;
        }

        if (host.AuthMethod == AuthMethodType.Password && !host.CredentialId.HasValue)
        {
            return true;
        }

        return false;
    }

    /// <summary>Returns <see langword="true"/> when the host uses an encrypted SSH key whose passphrase is not saved in the vault.</summary>
    public bool NeedsRuntimeKeyPassphrase(HostProfile host)
    {
        if (host.AuthMethod != AuthMethodType.PrivateKey || !host.SshKeyId.HasValue)
        {
            return false;
        }

        StoredSshKey? key = _vault.GetSshKey(host.SshKeyId.Value);
        return key is not null && key.HasPassphrase && string.IsNullOrEmpty(key.EncryptedPassphrase);
    }
}

