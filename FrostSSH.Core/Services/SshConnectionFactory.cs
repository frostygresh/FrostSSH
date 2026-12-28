using System.Security.Cryptography;
using System.Text;
using FrostSSH.Core.Models;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace FrostSSH.Core.Services;

public sealed record HostKeyPromptInfo(
    string Hostname,
    int Port,
    string Algorithm,
    string FingerprintSha256,
    bool IsKeyChanged,
    string? PreviousFingerprintSha256);

public sealed record RuntimeCredentials(
    string? Password = null,
    string? KeyPassphrase = null);

public delegate Task<bool> HostKeyApprovalCallback(HostKeyPromptInfo info);

public sealed class SshConnectionFactory
{
    private readonly VaultService _vault;

    public SshConnectionFactory(VaultService vault)
    {
        _vault = vault;
    }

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

