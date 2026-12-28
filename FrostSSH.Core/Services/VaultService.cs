using System.Text.Json;
using System.Text.Json.Serialization;
using FrostSSH.Core.Models;
using FrostSSH.Core.Security;

namespace FrostSSH.Core.Services;

/// <summary>
/// Thread-safe persistence layer for FrostSSH hosts, DPAPI-encrypted passwords and SSH keys,
/// tunnel profiles, TOFU known hosts, and application settings.
/// </summary>
public sealed class VaultService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly IDataProtector _protector;
    private VaultData _data = new();
    private bool _loaded;

    /// <summary>Absolute path to the JSON vault file on disk.</summary>
    public string VaultFilePath { get; }

    /// <summary>Raised whenever vault data or settings are modified and saved.</summary>
    public event EventHandler? VaultChanged;

    /// <summary>
    /// Creates a new vault service backed by <paramref name="vaultFilePath"/> (defaults to <c>%LocalAppData%\FrostSSH\vault.json</c>).
    /// </summary>
    public VaultService(string? vaultFilePath = null, IDataProtector? protector = null)
    {
        _protector = protector ?? new WindowsDpapiProtector();
        if (!string.IsNullOrWhiteSpace(vaultFilePath))
        {
            VaultFilePath = vaultFilePath;
        }
        else
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            VaultFilePath = Path.Combine(appData, "FrostSSH", "vault.json");
        }
    }

    /// <summary>Loads the vault asynchronously from disk, creating an empty vault in memory if none exists yet.</summary>
    public async Task LoadAsync(CancellationToken ct = default)
    {
        await _lock.WaitAsync(ct);
        try
        {
            if (File.Exists(VaultFilePath))
            {
                string json = await File.ReadAllTextAsync(VaultFilePath, ct);
                _data = JsonSerializer.Deserialize<VaultData>(json, JsonOptions) ?? new VaultData();
            }
            else
            {
                _data = new VaultData();
            }

            _data.Settings ??= new AppSettings();
            _loaded = true;
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>
    /// Performs lazy synchronous initialization so callers on WinUI 3's synchronous <c>OnLaunched</c> path
    /// can read settings safely without deadlocking or awaiting prior to window activation.
    /// </summary>
    private void EnsureLoadedSync()
    {
        if (_loaded)
        {
            return;
        }

        _lock.Wait();
        try
        {
            if (_loaded)
            {
                return;
            }

            if (File.Exists(VaultFilePath))
            {
                string json = File.ReadAllText(VaultFilePath);
                _data = JsonSerializer.Deserialize<VaultData>(json, JsonOptions) ?? new VaultData();
            }
            else
            {
                _data = new VaultData();
            }

            _data.Settings ??= new AppSettings();
            _loaded = true;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task SaveAsync(CancellationToken ct = default)
    {
        await _lock.WaitAsync(ct);
        try
        {
            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>
    /// Atomically writes the serialized vault to a temporary sibling file and swaps it into place
    /// so an interrupted write can never corrupt <see cref="VaultFilePath"/>.
    /// </summary>
    private async Task SaveInternalAsync(CancellationToken ct)
    {
        string? dir = Path.GetDirectoryName(VaultFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string json = JsonSerializer.Serialize(_data, JsonOptions);
        string tempPath = VaultFilePath + ".tmp";
        await File.WriteAllTextAsync(tempPath, json, ct);
        File.Move(tempPath, VaultFilePath, overwrite: true);
    }

    // --- Read Views ---

    public IReadOnlyList<HostProfile> GetHosts()
    {
        EnsureLoadedSync();
        return _data.Hosts.OrderBy(h => h.Group).ThenBy(h => h.Name).ToList();
    }

    public HostProfile? GetHost(Guid id)
    {
        EnsureLoadedSync();
        return _data.Hosts.FirstOrDefault(h => h.Id == id);
    }

    public IReadOnlyList<StoredCredential> GetCredentials()
    {
        EnsureLoadedSync();
        return _data.Credentials.OrderBy(c => c.Name).ToList();
    }

    public StoredCredential? GetCredential(Guid id)
    {
        EnsureLoadedSync();
        return _data.Credentials.FirstOrDefault(c => c.Id == id);
    }

    public IReadOnlyList<StoredSshKey> GetSshKeys()
    {
        EnsureLoadedSync();
        return _data.SshKeys.OrderBy(k => k.Name).ToList();
    }

    public StoredSshKey? GetSshKey(Guid id)
    {
        EnsureLoadedSync();
        return _data.SshKeys.FirstOrDefault(k => k.Id == id);
    }

    public IReadOnlyList<TunnelProfile> GetTunnels()
    {
        EnsureLoadedSync();
        return _data.Tunnels.OrderBy(t => t.Name).ToList();
    }

    public IReadOnlyList<TunnelProfile> GetTunnelsForHost(Guid hostId)
    {
        EnsureLoadedSync();
        return _data.Tunnels.Where(t => t.HostProfileId == hostId).OrderBy(t => t.Name).ToList();
    }

    public IReadOnlyList<KnownHostEntry> GetKnownHosts()
    {
        EnsureLoadedSync();
        return _data.KnownHosts.OrderBy(k => k.HostKey).ToList();
    }

    public AppSettings GetSettings()
    {
        EnsureLoadedSync();
        return _data.Settings;
    }

    // --- Hosts CRUD ---

    public async Task SaveHostAsync(HostProfile host, CancellationToken ct = default)
    {
        EnsureLoadedSync();
        await _lock.WaitAsync(ct);
        try
        {
            int idx = _data.Hosts.FindIndex(h => h.Id == host.Id);
            if (idx >= 0)
            {
                _data.Hosts[idx] = host;
            }
            else
            {
                _data.Hosts.Add(host);
            }

            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    public async Task MarkHostConnectedAsync(Guid hostId, CancellationToken ct = default)
    {
        EnsureLoadedSync();
        await _lock.WaitAsync(ct);
        try
        {
            HostProfile? host = _data.Hosts.FirstOrDefault(h => h.Id == hostId);
            if (host is not null)
            {
                host.LastConnectedAt = DateTimeOffset.UtcNow;
                await SaveInternalAsync(ct);
            }
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    public async Task DeleteHostAsync(Guid hostId, CancellationToken ct = default)
    {
        EnsureLoadedSync();
        await _lock.WaitAsync(ct);
        try
        {
            _data.Hosts.RemoveAll(h => h.Id == hostId);
            _data.Tunnels.RemoveAll(t => t.HostProfileId == hostId);
            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    // --- Credentials CRUD (DPAPI encrypted passwords) ---

    public async Task<StoredCredential> SaveCredentialAsync(
        Guid? id,
        string name,
        string username,
        string? newPlaintextPassword,
        string notes,
        CancellationToken ct = default)
    {
        EnsureLoadedSync();
        StoredCredential result;
        await _lock.WaitAsync(ct);
        try
        {
            StoredCredential? existing = id.HasValue
                ? _data.Credentials.FirstOrDefault(c => c.Id == id.Value)
                : null;

            if (existing is not null)
            {
                existing.Name = name.Trim();
                existing.Username = username.Trim();
                if (newPlaintextPassword is not null)
                {
                    existing.EncryptedPassword = _protector.Protect(newPlaintextPassword);
                }

                existing.Notes = notes;
                existing.UpdatedAt = DateTimeOffset.UtcNow;
                result = existing;
            }
            else
            {
                result = new StoredCredential
                {
                    Id = id ?? Guid.NewGuid(),
                    Name = name.Trim(),
                    Username = username.Trim(),
                    EncryptedPassword = _protector.Protect(newPlaintextPassword ?? string.Empty),
                    Notes = notes,
                    CreatedAt = DateTimeOffset.UtcNow,
                    UpdatedAt = DateTimeOffset.UtcNow
                };
                _data.Credentials.Add(result);
            }

            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
        return result;
    }

    public string RevealCredentialPassword(Guid credentialId)
    {
        StoredCredential? cred = GetCredential(credentialId);
        if (cred is null || string.IsNullOrEmpty(cred.EncryptedPassword))
        {
            return string.Empty;
        }

        return _protector.Unprotect(cred.EncryptedPassword);
    }

    public async Task DeleteCredentialAsync(Guid credentialId, CancellationToken ct = default)
    {
        EnsureLoadedSync();
        await _lock.WaitAsync(ct);
        try
        {
            _data.Credentials.RemoveAll(c => c.Id == credentialId);
            foreach (HostProfile host in _data.Hosts.Where(h => h.CredentialId == credentialId))
            {
                host.CredentialId = null;
            }

            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    // --- SSH Keys CRUD (DPAPI encrypted private key + optional passphrase) ---

    public async Task<StoredSshKey> SaveSshKeyAsync(
        string name,
        string algorithmDisplay,
        string publicKeyOpenSsh,
        string fingerprintSha256,
        string comment,
        string plaintextPrivateKey,
        string? plaintextPassphrase,
        bool hasPassphrase,
        CancellationToken ct = default)
    {
        EnsureLoadedSync();
        StoredSshKey entry;
        await _lock.WaitAsync(ct);
        try
        {
            entry = new StoredSshKey
            {
                Id = Guid.NewGuid(),
                Name = name.Trim(),
                AlgorithmDisplay = algorithmDisplay,
                PublicKeyOpenSsh = publicKeyOpenSsh.Trim(),
                FingerprintSha256 = fingerprintSha256,
                Comment = comment,
                EncryptedPrivateKey = _protector.Protect(plaintextPrivateKey),
                EncryptedPassphrase = !string.IsNullOrEmpty(plaintextPassphrase)
                    ? _protector.Protect(plaintextPassphrase)
                    : null,
                HasPassphrase = hasPassphrase || !string.IsNullOrEmpty(plaintextPassphrase),
                CreatedAt = DateTimeOffset.UtcNow
            };
            _data.SshKeys.Add(entry);
            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
        return entry;
    }

    public (string PrivateKeyPem, string? Passphrase) RevealSshKey(Guid keyId)
    {
        StoredSshKey? key = GetSshKey(keyId)
            ?? throw new KeyNotFoundException($"SSH key {keyId} was not found in the vault.");

        string privateKey = _protector.Unprotect(key.EncryptedPrivateKey);
        string? passphrase = !string.IsNullOrEmpty(key.EncryptedPassphrase)
            ? _protector.Unprotect(key.EncryptedPassphrase)
            : null;

        return (privateKey, passphrase);
    }

    public async Task DeleteSshKeyAsync(Guid keyId, CancellationToken ct = default)
    {
        EnsureLoadedSync();
        await _lock.WaitAsync(ct);
        try
        {
            _data.SshKeys.RemoveAll(k => k.Id == keyId);
            foreach (HostProfile host in _data.Hosts.Where(h => h.SshKeyId == keyId))
            {
                host.SshKeyId = null;
            }

            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    // --- Tunnels CRUD ---

    public async Task SaveTunnelAsync(TunnelProfile tunnel, CancellationToken ct = default)
    {
        EnsureLoadedSync();
        await _lock.WaitAsync(ct);
        try
        {
            int idx = _data.Tunnels.FindIndex(t => t.Id == tunnel.Id);
            if (idx >= 0)
            {
                _data.Tunnels[idx] = tunnel;
            }
            else
            {
                _data.Tunnels.Add(tunnel);
            }

            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    public async Task DeleteTunnelAsync(Guid tunnelId, CancellationToken ct = default)
    {
        EnsureLoadedSync();
        await _lock.WaitAsync(ct);
        try
        {
            _data.Tunnels.RemoveAll(t => t.Id == tunnelId);
            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    // --- Known Hosts (TOFU) ---

    public KnownHostEntry? FindKnownHost(string hostname, int port)
    {
        EnsureLoadedSync();
        string key = FormatKnownHostKey(hostname, port);
        return _data.KnownHosts.FirstOrDefault(k => string.Equals(k.HostKey, key, StringComparison.OrdinalIgnoreCase));
    }

    public async Task TrustHostKeyAsync(string hostname, int port, string algorithm, string fingerprintSha256, CancellationToken ct = default)
    {
        EnsureLoadedSync();
        string key = FormatKnownHostKey(hostname, port);
        await _lock.WaitAsync(ct);
        try
        {
            KnownHostEntry? existing = _data.KnownHosts.FirstOrDefault(
                k => string.Equals(k.HostKey, key, StringComparison.OrdinalIgnoreCase));

            if (existing is not null)
            {
                existing.Algorithm = algorithm;
                existing.FingerprintSha256 = fingerprintSha256;
                existing.LastSeenAt = DateTimeOffset.UtcNow;
            }
            else
            {
                _data.KnownHosts.Add(new KnownHostEntry
                {
                    HostKey = key,
                    Algorithm = algorithm,
                    FingerprintSha256 = fingerprintSha256,
                    FirstSeenAt = DateTimeOffset.UtcNow,
                    LastSeenAt = DateTimeOffset.UtcNow
                });
            }

            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    public async Task RemoveKnownHostAsync(string hostKey, CancellationToken ct = default)
    {
        EnsureLoadedSync();
        await _lock.WaitAsync(ct);
        try
        {
            _data.KnownHosts.RemoveAll(k => string.Equals(k.HostKey, hostKey, StringComparison.OrdinalIgnoreCase));
            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    public async Task ClearKnownHostsAsync(CancellationToken ct = default)
    {
        EnsureLoadedSync();
        await _lock.WaitAsync(ct);
        try
        {
            _data.KnownHosts.Clear();
            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    public async Task UpdateSettingsAsync(Action<AppSettings> mutate, CancellationToken ct = default)
    {
        EnsureLoadedSync();
        await _lock.WaitAsync(ct);
        try
        {
            mutate(_data.Settings);
            await SaveInternalAsync(ct);
        }
        finally
        {
            _lock.Release();
        }

        VaultChanged?.Invoke(this, EventArgs.Empty);
    }

    public static string FormatKnownHostKey(string hostname, int port) =>
        $"{hostname.Trim().ToLowerInvariant()}:{port}";
}

