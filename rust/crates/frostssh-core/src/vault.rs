//! Thread-safe JSON vault persistence for FrostSSH hosts, secrets, tunnels, known hosts, and settings.
//!
//! # Key Design Invariants
//!
//! - **C# WinUI 3 Compatibility**: Persists to `%LocalAppData%\FrostSSH\vault.json` using the
//!   PascalCase [`VaultData`] schema and Windows DPAPI entropy shared with the C# FrostSSH client.
//! - **No Plaintext Secrets on Disk**: Passwords, SSH private keys, and passphrases are always
//!   encrypted through [`DataProtector`] before being written to the vault file.
//! - **Atomic Persistence**: Every mutation serializes the full [`VaultData`] snapshot to a sibling
//!   `.tmp` file while holding the write lock and atomically renames it over `vault.json` (with a
//!   Windows-safe remove-and-rename fallback if the target already exists).
//! - **Referential Cleanup**: Deleting a host cascades to its tunnels; deleting a credential or SSH
//!   key clears dangling foreign-key references on all hosts.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use uuid::Uuid;

use crate::models::{
    AppSettings, HostProfile, KnownHostEntry, StoredCredential, StoredSshKey, TunnelProfile,
    VaultData,
};
use crate::security::{DataProtector, WindowsDpapiProtector};

/// Thread-safe persistence layer for FrostSSH hosts, DPAPI-encrypted passwords and SSH keys,
/// tunnel profiles, TOFU known hosts, and application settings.
///
/// Uses the exact same `%LocalAppData%\FrostSSH\vault.json` schema and Windows DPAPI entropy
/// as the C# WinUI 3 FrostSSH client for seamless interoperability.
pub struct VaultService {
    /// On-disk location of `vault.json`.
    vault_file_path: PathBuf,
    /// Secret encryption provider (defaults to [`WindowsDpapiProtector`]).
    protector: Arc<dyn DataProtector>,
    /// In-memory vault state synchronized across UI and background SSH tasks.
    data: RwLock<VaultData>,
}

impl VaultService {
    /// Creates a new vault service backed by `vault_file_path`
    /// (defaults to `%LocalAppData%\FrostSSH\vault.json` on Windows) and `protector`
    /// (defaults to [`WindowsDpapiProtector`]).
    ///
    /// Note that the vault starts empty in memory until [`Self::load`] is called.
    pub fn new(
        vault_file_path: Option<PathBuf>,
        protector: Option<Arc<dyn DataProtector>>,
    ) -> Self {
        let path = vault_file_path.unwrap_or_else(Self::default_vault_path);
        let protector = protector.unwrap_or_else(|| Arc::new(WindowsDpapiProtector::new()));
        Self {
            vault_file_path: path,
            protector,
            data: RwLock::new(VaultData::default()),
        }
    }

    /// Returns the default OS-specific path to FrostSSH's `vault.json`
    /// (`%LocalAppData%\FrostSSH\vault.json` on Windows).
    pub fn default_vault_path() -> PathBuf {
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        base.join("FrostSSH").join("vault.json")
    }

    /// Returns the path of the `vault.json` file managed by this instance.
    pub fn vault_file_path(&self) -> &Path {
        &self.vault_file_path
    }

    /// Loads the vault from disk into memory, initializing an empty default vault if the file
    /// does not exist yet.
    ///
    /// # Errors
    /// Returns an error if the existing file cannot be read, contains invalid JSON, or if the
    /// internal `RwLock` is poisoned.
    pub fn load(&self) -> Result<()> {
        let loaded = if self.vault_file_path.exists() {
            let json = fs::read_to_string(&self.vault_file_path).with_context(|| {
                format!("Failed to read vault file {}", self.vault_file_path.display())
            })?;
            serde_json::from_str::<VaultData>(&json).with_context(|| {
                format!("Failed to parse vault JSON {}", self.vault_file_path.display())
            })?
        } else {
            VaultData::default()
        };

        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        *guard = loaded;
        Ok(())
    }

    /// Atomically writes `data` to a sibling `.tmp` file and swaps it into place.
    ///
    /// Must be called while holding the `self.data` write lock so concurrent mutations cannot
    /// race on the `.tmp` file or overwrite newer state with older snapshots.
    fn save_locked(&self, data: &VaultData) -> Result<()> {
        if let Some(parent) = self.vault_file_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("Failed to create vault directory {}", parent.display())
            })?;
        }

        let json = serde_json::to_string_pretty(data).context("Failed to serialize vault JSON")?;
        // Append ".tmp" to the OsString directly so paths without UTF-8 or with dots are preserved.
        let mut temp_os = self.vault_file_path.as_os_str().to_os_string();
        temp_os.push(".tmp");
        let temp_path = PathBuf::from(temp_os);

        fs::write(&temp_path, json.as_bytes())
            .with_context(|| format!("Failed to write temp vault {}", temp_path.display()))?;

        // On Windows, fs::rename may fail if destination exists on older filesystems; remove/replace safely.
        if let Err(err) = fs::rename(&temp_path, &self.vault_file_path) {
            if self.vault_file_path.exists() {
                let _ = fs::remove_file(&self.vault_file_path);
                fs::rename(&temp_path, &self.vault_file_path).with_context(|| {
                    format!(
                        "Failed to replace vault {} (initial error: {})",
                        self.vault_file_path.display(),
                        err
                    )
                })?;
            } else {
                return Err(err).with_context(|| {
                    format!("Failed to move temp vault to {}", self.vault_file_path.display())
                });
            }
        }

        Ok(())
    }

    // --- Read Views ---

    /// Returns all saved hosts sorted case-insensitively by `group`, then by `name`.
    pub fn get_hosts(&self) -> Vec<HostProfile> {
        let guard = self.data.read().expect("vault read lock");
        let mut hosts = guard.hosts.clone();
        hosts.sort_by(|a, b| {
            a.group
                .to_lowercase()
                .cmp(&b.group.to_lowercase())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        hosts
    }

    /// Looks up a single saved host profile by its unique `id`.
    pub fn get_host(&self, id: Uuid) -> Option<HostProfile> {
        let guard = self.data.read().expect("vault read lock");
        guard.hosts.iter().find(|h| h.id == id).cloned()
    }

    /// Returns all stored password credentials sorted case-insensitively by `name`.
    pub fn get_credentials(&self) -> Vec<StoredCredential> {
        let guard = self.data.read().expect("vault read lock");
        let mut creds = guard.credentials.clone();
        creds.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        creds
    }

    /// Looks up a single stored credential by its unique `id`.
    pub fn get_credential(&self, id: Uuid) -> Option<StoredCredential> {
        let guard = self.data.read().expect("vault read lock");
        guard.credentials.iter().find(|c| c.id == id).cloned()
    }

    /// Returns all stored SSH keys sorted case-insensitively by `name`.
    pub fn get_ssh_keys(&self) -> Vec<StoredSshKey> {
        let guard = self.data.read().expect("vault read lock");
        let mut keys = guard.ssh_keys.clone();
        keys.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        keys
    }

    /// Looks up a single stored SSH key by its unique `id`.
    pub fn get_ssh_key(&self, id: Uuid) -> Option<StoredSshKey> {
        let guard = self.data.read().expect("vault read lock");
        guard.ssh_keys.iter().find(|k| k.id == id).cloned()
    }

    /// Returns all saved tunnel profiles sorted case-insensitively by `name`.
    pub fn get_tunnels(&self) -> Vec<TunnelProfile> {
        let guard = self.data.read().expect("vault read lock");
        let mut tunnels = guard.tunnels.clone();
        tunnels.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        tunnels
    }

    /// Returns all tunnel profiles associated with `host_id`, sorted case-insensitively by `name`.
    pub fn get_tunnels_for_host(&self, host_id: Uuid) -> Vec<TunnelProfile> {
        let guard = self.data.read().expect("vault read lock");
        let mut tunnels: Vec<_> = guard
            .tunnels
            .iter()
            .filter(|t| t.host_profile_id == host_id)
            .cloned()
            .collect();
        tunnels.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        tunnels
    }

    /// Returns all pinned TOFU known-host entries sorted case-insensitively by `host_key`.
    pub fn get_known_hosts(&self) -> Vec<KnownHostEntry> {
        let guard = self.data.read().expect("vault read lock");
        let mut known = guard.known_hosts.clone();
        known.sort_by(|a, b| a.host_key.to_lowercase().cmp(&b.host_key.to_lowercase()));
        known
    }

    /// Returns a cloned snapshot of the current [`AppSettings`].
    pub fn get_settings(&self) -> AppSettings {
        let guard = self.data.read().expect("vault read lock");
        guard.settings.clone()
    }

    // --- Hosts CRUD ---

    /// Inserts a new [`HostProfile`] or replaces the existing entry with the same `id`, then persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn save_host(&self, host: HostProfile) -> Result<()> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        if let Some(existing) = guard.hosts.iter_mut().find(|h| h.id == host.id) {
            *existing = host;
        } else {
            guard.hosts.push(host);
        }
        self.save_locked(&guard)
    }

    /// Updates `last_connected_at` to `Utc::now()` for `host_id` if present, then persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn mark_host_connected(&self, host_id: Uuid) -> Result<()> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        if let Some(host) = guard.hosts.iter_mut().find(|h| h.id == host_id) {
            host.last_connected_at = Some(Utc::now());
            self.save_locked(&guard)?;
        }
        Ok(())
    }

    /// Deletes a host profile and cascades deletion to all tunnels referencing `host_id`, then persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn delete_host(&self, host_id: Uuid) -> Result<()> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        guard.hosts.retain(|h| h.id != host_id);
        // Cascade delete tunnels bound to the removed host so no orphaned tunnels remain.
        guard.tunnels.retain(|t| t.host_profile_id != host_id);
        self.save_locked(&guard)
    }

    // --- Credentials CRUD ---

    /// Creates or updates a [`StoredCredential`], encrypting `new_plaintext_password` via [`DataProtector`].
    ///
    /// When updating an existing credential (`id` matches an entry) and `new_plaintext_password` is
    /// `None`, the previously encrypted password is preserved unchanged.
    ///
    /// # Errors
    /// Returns an error if encryption fails, the lock is poisoned, or persistence fails.
    pub fn save_credential(
        &self,
        id: Option<Uuid>,
        name: &str,
        username: &str,
        new_plaintext_password: Option<&str>,
        notes: &str,
    ) -> Result<StoredCredential> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        let now = Utc::now();

        let result = if let Some(target_id) = id
            && let Some(existing) = guard.credentials.iter_mut().find(|c| c.id == target_id)
        {
            existing.name = name.trim().to_string();
            existing.username = username.trim().to_string();
            if let Some(plain) = new_plaintext_password {
                existing.encrypted_password = self.protector.protect(plain)?;
            }
            existing.notes = notes.to_string();
            existing.updated_at = now;
            existing.clone()
        } else {
            let entry = StoredCredential {
                id: id.unwrap_or_else(Uuid::new_v4),
                name: name.trim().to_string(),
                username: username.trim().to_string(),
                encrypted_password: self
                    .protector
                    .protect(new_plaintext_password.unwrap_or_default())?,
                notes: notes.to_string(),
                created_at: now,
                updated_at: now,
            };
            guard.credentials.push(entry.clone());
            entry
        };

        self.save_locked(&guard)?;
        Ok(result)
    }

    /// Decrypts and returns the plaintext password for `credential_id`.
    ///
    /// Returns `Ok(String::new())` if the credential does not exist or has an empty password.
    ///
    /// # Errors
    /// Returns an error if [`DataProtector::unprotect`] fails.
    pub fn reveal_credential_password(&self, credential_id: Uuid) -> Result<String> {
        let cred = match self.get_credential(credential_id) {
            Some(c) if !c.encrypted_password.is_empty() => c,
            _ => return Ok(String::new()),
        };
        self.protector.unprotect(&cred.encrypted_password)
    }

    /// Deletes a stored credential, clears `credential_id` on any hosts referencing it, and persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn delete_credential(&self, credential_id: Uuid) -> Result<()> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        guard.credentials.retain(|c| c.id != credential_id);
        for host in &mut guard.hosts {
            if host.credential_id == Some(credential_id) {
                host.credential_id = None;
            }
        }
        self.save_locked(&guard)
    }

    // --- SSH Keys CRUD ---

    /// Encrypts and stores a generated or imported SSH key pair in the vault.
    ///
    /// `plaintext_private_key` (and optional `plaintext_passphrase`) are encrypted via
    /// [`DataProtector`] before persistence. `has_passphrase` is set to `true` whenever either
    /// the caller flags the key as passphrase-protected or a non-empty passphrase is supplied.
    ///
    /// # Errors
    /// Returns an error if encryption fails, the lock is poisoned, or persisting `vault.json` fails.
    #[allow(clippy::too_many_arguments)]
    pub fn save_ssh_key(
        &self,
        name: &str,
        algorithm_display: &str,
        public_key_open_ssh: &str,
        fingerprint_sha256: &str,
        comment: &str,
        plaintext_private_key: &str,
        plaintext_passphrase: Option<&str>,
        has_passphrase: bool,
    ) -> Result<StoredSshKey> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        let encrypted_private_key = self.protector.protect(plaintext_private_key)?;
        let encrypted_passphrase = match plaintext_passphrase {
            Some(p) if !p.is_empty() => Some(self.protector.protect(p)?),
            _ => None,
        };

        let entry = StoredSshKey {
            id: Uuid::new_v4(),
            name: name.trim().to_string(),
            algorithm_display: algorithm_display.to_string(),
            public_key_open_ssh: public_key_open_ssh.trim().to_string(),
            fingerprint_sha256: fingerprint_sha256.to_string(),
            comment: comment.to_string(),
            encrypted_private_key,
            encrypted_passphrase,
            has_passphrase: has_passphrase
                || plaintext_passphrase.is_some_and(|p| !p.is_empty()),
            created_at: Utc::now(),
        };

        guard.ssh_keys.push(entry.clone());
        self.save_locked(&guard)?;
        Ok(entry)
    }

    /// Decrypts and returns `(private_key_pem, optional_passphrase)` for `key_id`.
    ///
    /// # Errors
    /// Returns an error if `key_id` does not exist in the vault or if decryption fails.
    pub fn reveal_ssh_key(&self, key_id: Uuid) -> Result<(String, Option<String>)> {
        let key = self
            .get_ssh_key(key_id)
            .ok_or_else(|| anyhow!("SSH key {key_id} was not found in the vault."))?;

        let private_key = self.protector.unprotect(&key.encrypted_private_key)?;
        let passphrase = match key.encrypted_passphrase {
            Some(ref enc) if !enc.is_empty() => Some(self.protector.unprotect(enc)?),
            _ => None,
        };

        Ok((private_key, passphrase))
    }

    /// Deletes a stored SSH key, clears `ssh_key_id` on any hosts referencing it, and persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn delete_ssh_key(&self, key_id: Uuid) -> Result<()> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        guard.ssh_keys.retain(|k| k.id != key_id);
        for host in &mut guard.hosts {
            if host.ssh_key_id == Some(key_id) {
                host.ssh_key_id = None;
            }
        }
        self.save_locked(&guard)
    }

    // --- Tunnels CRUD ---

    /// Inserts a new [`TunnelProfile`] or replaces the existing entry with the same `id`, then persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn save_tunnel(&self, tunnel: TunnelProfile) -> Result<()> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        if let Some(existing) = guard.tunnels.iter_mut().find(|t| t.id == tunnel.id) {
            *existing = tunnel;
        } else {
            guard.tunnels.push(tunnel);
        }
        self.save_locked(&guard)
    }

    /// Deletes a saved tunnel profile by `tunnel_id` and persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn delete_tunnel(&self, tunnel_id: Uuid) -> Result<()> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        guard.tunnels.retain(|t| t.id != tunnel_id);
        self.save_locked(&guard)
    }

    // --- Known Hosts (TOFU) ---

    /// Looks up a previously trusted SSH server host key by normalized `(hostname, port)`.
    pub fn find_known_host(&self, hostname: &str, port: u16) -> Option<KnownHostEntry> {
        let key = Self::format_known_host_key(hostname, port);
        let guard = self.data.read().expect("vault read lock");
        guard
            .known_hosts
            .iter()
            .find(|k| k.host_key.eq_ignore_ascii_case(&key))
            .cloned()
    }

    /// Records or updates a trusted SSH server host key fingerprint for `(hostname, port)` and persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn trust_host_key(
        &self,
        hostname: &str,
        port: u16,
        algorithm: &str,
        fingerprint_sha256: &str,
    ) -> Result<()> {
        let key = Self::format_known_host_key(hostname, port);
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        let now = Utc::now();

        if let Some(existing) = guard
            .known_hosts
            .iter_mut()
            .find(|k| k.host_key.eq_ignore_ascii_case(&key))
        {
            existing.algorithm = algorithm.to_string();
            existing.fingerprint_sha256 = fingerprint_sha256.to_string();
            existing.last_seen_at = now;
        } else {
            guard.known_hosts.push(KnownHostEntry {
                host_key: key,
                algorithm: algorithm.to_string(),
                fingerprint_sha256: fingerprint_sha256.to_string(),
                first_seen_at: now,
                last_seen_at: now,
            });
        }

        self.save_locked(&guard)
    }

    /// Removes a single known-host entry matching `host_key` (case-insensitive) and persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn remove_known_host(&self, host_key: &str) -> Result<()> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        guard
            .known_hosts
            .retain(|k| !k.host_key.eq_ignore_ascii_case(host_key));
        self.save_locked(&guard)
    }

    /// Clears all pinned TOFU known-host entries and persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn clear_known_hosts(&self) -> Result<()> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        guard.known_hosts.clear();
        self.save_locked(&guard)
    }

    /// Applies an in-place mutation closure to [`AppSettings`] under the vault write lock and persists.
    ///
    /// # Errors
    /// Returns an error if the lock is poisoned or persisting `vault.json` fails.
    pub fn update_settings(&self, mutate: impl FnOnce(&mut AppSettings)) -> Result<()> {
        let mut guard = self.data.write().map_err(|_| anyhow!("Vault lock poisoned"))?;
        mutate(&mut guard.settings);
        self.save_locked(&guard)
    }

    /// Formats a normalized `<lowercase_hostname>:<port>` key used to index [`KnownHostEntry`] records.
    pub fn format_known_host_key(hostname: &str, port: u16) -> String {
        format!("{}:{}", hostname.trim().to_lowercase(), port)
    }
}
