//! Integration tests for `frostssh-core` vault persistence, DPAPI secret encryption, C# WinUI 3
//! JSON schema compatibility, OpenSSH key generation/validation, POSIX `ls -la` parsing, remote
//! path utilities, tunnel spec normalization, and terminal catalog completeness.

use std::collections::HashSet;
use std::fs;

use frostssh_core::{
    AuthMethodType, BULK_TRANSFER_CHANNEL_BUFFER_SIZE, BULK_TRANSFER_CIPHER_ORDER,
    BULK_TRANSFER_WINDOW_SIZE, DataProtector, HostProfile, SshKeyAlgorithm,
    SshKeyGeneratorService, SshSessionProfile, TerminalTypeCatalog, TunnelProfile, TunnelSpec,
    TunnelType, VaultData, VaultService, WindowsDpapiProtector, build_client_config,
    combine_remote_path, get_parent_remote_path, parse_remote_ls, resolve_default_local_directory,
};
use tempfile::TempDir;

/// Verifies `WindowsDpapiProtector` encrypts into an opaque payload and decrypts losslessly.
#[test]
fn dpapi_protector_round_trips_secret_and_differs_from_plaintext() {
    let protector = WindowsDpapiProtector::new();
    let secret = "SuperSecretP@ssword#2026";

    let cipher = protector.protect(secret).expect("protect");
    assert_ne!(secret, cipher);
    assert!(!cipher.contains(secret));

    let round_trip = protector.unprotect(&cipher).expect("unprotect");
    assert_eq!(secret, round_trip);
}

/// Verifies vault persistence never leaks plaintext passwords, passphrases, or private keys to
/// disk, emits PascalCase JSON keys compatible with the C# client, and round-trips across reloads.
#[test]
fn vault_persists_encrypted_secrets_never_plaintext_on_disk() {
    let tmp = TempDir::new().expect("tempdir");
    let vault_path = tmp.path().join("vault.json");

    let vault = VaultService::new(Some(vault_path.clone()), None);
    vault.load().expect("load empty");

    let plain_password = "MyUltraSecretSshPassword!99";
    let plain_passphrase = "KeyUnlockPassphrase!88";

    let cred = vault
        .save_credential(None, "Prod Cred", "admin", Some(plain_password), "note")
        .expect("save cred");

    let key_gen = SshKeyGeneratorService::new();
    let key_pair = key_gen
        .generate(SshKeyAlgorithm::Ed25519, "unit@test", Some(plain_passphrase))
        .expect("generate ed25519");

    let saved_key = vault
        .save_ssh_key(
            "Test Ed25519",
            &key_pair.algorithm_display,
            &key_pair.public_key_open_ssh,
            &key_pair.fingerprint_sha256,
            &key_pair.comment,
            &key_pair.private_key_open_ssh,
            Some(plain_passphrase),
            true,
        )
        .expect("save key");

    // Verify raw file on disk contains NO plaintext secrets
    let raw_disk_json = fs::read_to_string(&vault_path).expect("read disk vault");
    assert!(!raw_disk_json.contains(plain_password));
    assert!(!raw_disk_json.contains(plain_passphrase));
    assert!(!raw_disk_json.contains("BEGIN OPENSSH PRIVATE KEY"));
    // Verify PascalCase C# schema compatibility
    assert!(raw_disk_json.contains("\"SchemaVersion\""));
    assert!(raw_disk_json.contains("\"EncryptedPassword\""));
    assert!(raw_disk_json.contains("\"EncryptedPrivateKey\""));

    // Reload into a brand-new VaultService instance and verify decryption
    let reloaded = VaultService::new(Some(vault_path), None);
    reloaded.load().expect("reload");

    assert_eq!(
        plain_password,
        reloaded
            .reveal_credential_password(cred.id)
            .expect("reveal password")
    );
    let (revealed_pem, revealed_passphrase) =
        reloaded.reveal_ssh_key(saved_key.id).expect("reveal key");
    assert_eq!(key_pair.private_key_open_ssh, revealed_pem);
    assert_eq!(Some(plain_passphrase.to_string()), revealed_passphrase);
}

/// Verifies `VaultData` deserializes an exact PascalCase JSON payload produced by the C# WinUI 3 client.
#[test]
fn vault_deserializes_csharp_pascal_case_json() {
    let csharp_json = r#"{
  "SchemaVersion": 1,
  "Hosts": [
    {
      "Id": "11111111-2222-3333-4444-555555555555",
      "Name": "Homelab",
      "Group": "Lab",
      "Hostname": "192.168.1.50",
      "Port": 2222,
      "Username": "brian",
      "AuthMethod": "PrivateKey",
      "CredentialId": null,
      "SshKeyId": null,
      "TerminalType": "vt220",
      "KeepAliveSeconds": 30,
      "PreferredTransferProtocol": "Sftp",
      "StartupCommand": "tmux attach",
      "Notes": "Primary box",
      "CreatedAt": "2026-03-01T12:00:00+00:00",
      "LastConnectedAt": null
    }
  ],
  "Credentials": [],
  "SshKeys": [],
  "Tunnels": [
    {
      "Id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "Name": "SOCKS Proxy",
      "HostProfileId": "11111111-2222-3333-4444-555555555555",
      "Type": "Dynamic",
      "LocalBindAddress": "127.0.0.1",
      "LocalPort": 1080,
      "RemoteHost": "127.0.0.1",
      "RemotePort": 80,
      "AutoStartWithHost": true,
      "Notes": ""
    }
  ],
  "KnownHosts": [],
  "Settings": {
    "DefaultTerminalType": "xterm-256color",
    "TerminalTheme": "Dracula",
    "FontFamily": "Cascadia Mono",
    "FontSize": 15,
    "CursorStyle": "Bar",
    "CursorBlink": false,
    "ScrollbackLines": 8000,
    "DefaultTransferProtocol": "Scp",
    "DefaultLocalScpDirectory": null,
    "DefaultKeepAliveSeconds": 45,
    "StrictHostKeyChecking": true,
    "AppTheme": "Dark",
    "HostsViewMode": "Tiles"
  }
}"#;

    let data: VaultData = serde_json::from_str(csharp_json).expect("deserialize C# vault JSON");
    assert_eq!(data.schema_version, 1);
    assert_eq!(data.hosts.len(), 1);
    assert_eq!(data.hosts[0].name, "Homelab");
    assert_eq!(data.hosts[0].auth_method, AuthMethodType::PrivateKey);
    assert_eq!(data.tunnels.len(), 1);
    assert_eq!(data.tunnels[0].tunnel_type, TunnelType::Dynamic);
    assert_eq!(data.settings.terminal_theme, "Dracula");
    assert_eq!(data.settings.font_size, 15);
}

/// Verifies CRUD operations for hosts, tunnels, and TOFU known hosts, including cascade deletion
/// of tunnels when their parent host is deleted.
#[test]
fn vault_crud_and_cascade_delete_works_for_hosts_tunnels_and_known_hosts() {
    let tmp = TempDir::new().expect("tempdir");
    let vault_path = tmp.path().join("vault.json");
    let vault = VaultService::new(Some(vault_path), None);
    vault.load().expect("load");

    let host = HostProfile {
        name: "Homelab".into(),
        hostname: "192.168.1.50".into(),
        port: 2222,
        username: "brian".into(),
        terminal_type: "vt220".into(),
        ..Default::default()
    };
    let host_id = host.id;
    vault.save_host(host).expect("save host");

    let tunnel = TunnelProfile {
        name: "Postgres Local".into(),
        host_profile_id: host_id,
        tunnel_type: TunnelType::Local,
        local_bind_address: "127.0.0.1".into(),
        local_port: 5432,
        remote_host: "127.0.0.1".into(),
        remote_port: 5432,
        auto_start_with_host: true,
        ..Default::default()
    };
    vault.save_tunnel(tunnel).expect("save tunnel");

    vault
        .trust_host_key("192.168.1.50", 2222, "ssh-ed25519", "SHA256:abc123")
        .expect("trust host key");

    assert_eq!(vault.get_hosts().len(), 1);
    assert_eq!(vault.get_tunnels_for_host(host_id).len(), 1);
    assert_eq!(
        vault
            .find_known_host("192.168.1.50", 2222)
            .map(|k| k.fingerprint_sha256),
        Some("SHA256:abc123".to_string())
    );

    // Deleting host cascades to its tunnels
    vault.delete_host(host_id).expect("delete host");
    assert!(vault.get_hosts().is_empty());
    assert!(vault.get_tunnels().is_empty());
}

/// Verifies unencrypted Ed25519, RSA, and ECDSA OpenSSH v1 keys decode cleanly in `russh` with
/// matching SHA-256 fingerprints.
#[test]
fn keygen_unencrypted_keys_load_cleanly_in_russh() {
    let keygen = SshKeyGeneratorService::new();
    let cases = [
        (SshKeyAlgorithm::Ed25519, "ssh-ed25519"),
        (SshKeyAlgorithm::Rsa2048, "ssh-rsa"),
        (SshKeyAlgorithm::EcdsaP256, "ecdsa-sha2-nistp256"),
        (SshKeyAlgorithm::EcdsaP384, "ecdsa-sha2-nistp384"),
        (SshKeyAlgorithm::EcdsaP521, "ecdsa-sha2-nistp521"),
    ];

    for (algo, expected_prefix) in cases {
        let pair = keygen
            .generate(algo, "test@frostssh", None)
            .expect("generate unencrypted key");
        assert!(pair.private_key_open_ssh.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(pair.private_key_open_ssh.contains("-----END OPENSSH PRIVATE KEY-----"));
        assert!(pair.public_key_open_ssh.starts_with(&format!("{expected_prefix} ")));
        assert!(pair.public_key_open_ssh.ends_with(" test@frostssh"));
        assert!(pair.fingerprint_sha256.starts_with("SHA256:"));
        assert!(!pair.has_passphrase);

        let imported = keygen
            .inspect_and_validate_private_key(&pair.private_key_open_ssh, None)
            .expect("russh inspect unencrypted");
        assert_eq!(pair.fingerprint_sha256, imported.fingerprint_sha256);
    }
}

/// Verifies bcrypt + AES-256-CTR passphrase-encrypted keys decrypt with the right passphrase and
/// reject wrong or missing passphrases.
#[test]
fn keygen_passphrase_encrypted_keys_decrypt_and_reject_wrong_passphrase() {
    let keygen = SshKeyGeneratorService::new();
    let passphrase = "CorrectHorseBatteryStaple!42";

    for algo in [
        SshKeyAlgorithm::Ed25519,
        SshKeyAlgorithm::Rsa2048,
        SshKeyAlgorithm::EcdsaP256,
    ] {
        let pair = keygen
            .generate(algo, "enc@frostssh", Some(passphrase))
            .expect("generate encrypted key");
        assert!(pair.has_passphrase);
        assert!(pair.private_key_open_ssh.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));

        let imported = keygen
            .inspect_and_validate_private_key(&pair.private_key_open_ssh, Some(passphrase))
            .expect("decrypt with correct passphrase");
        assert_eq!(pair.fingerprint_sha256, imported.fingerprint_sha256);
        assert!(imported.has_passphrase);

        assert!(
            keygen.inspect_and_validate_private_key(&pair.private_key_open_ssh, Some("WrongPass!"))
                .is_err()
        );
        assert!(
            keygen.inspect_and_validate_private_key(&pair.private_key_open_ssh, None)
                .is_err()
        );
    }
}

/// Verifies POSIX `ls -la` parsing skips `.`/`..`/`total`, preserves spaces in filenames, strips
/// symlink targets, and sorts directories before files.
#[test]
fn remote_ls_parser_parses_posix_ls_output_correctly() {
    let sample_output = "\
total 24
drwxr-xr-x 4 user group 4096 Jan 10 12:30 .
drwxr-xr-x 3 root root  4096 Jan  1 00:00 ..
drwxr-xr-x 2 user group 4096 Feb 14 09:15 configs
-rw-r--r-- 1 user group 1024 Mar  3 18:22 deploy script.sh
lrwxrwxrwx 1 user group   11 Mar  4 10:00 current -> releases/v2
";

    let entries = parse_remote_ls(sample_output, "/home/user");
    assert_eq!(entries.len(), 3);

    // Directories sorted first
    assert_eq!(entries[0].name, "configs");
    assert!(entries[0].is_directory);
    assert_eq!(entries[0].full_path, "/home/user/configs");

    assert_eq!(entries[1].name, "current");
    assert!(!entries[1].is_directory);
    assert_eq!(entries[1].full_path, "/home/user/current");

    assert_eq!(entries[2].name, "deploy script.sh");
    assert_eq!(entries[2].size_bytes, 1024);
    assert_eq!(entries[2].permissions, "-rw-r--r--");
}

/// Verifies `combine_remote_path` and `get_parent_remote_path` normalize root and nested paths.
#[test]
fn remote_path_helpers_handle_root_and_nested_paths() {
    assert_eq!(combine_remote_path("/var", "log"), "/var/log");
    assert_eq!(combine_remote_path("/", "etc"), "/etc");
    assert_eq!(get_parent_remote_path("/var/log"), "/var");
    assert_eq!(get_parent_remote_path("/var"), "/");
    assert_eq!(get_parent_remote_path("/"), "/");
}

/// Verifies `TunnelSpec::from_profile` maps Local, Remote (including `"*"` -> `"0.0.0.0"`), and
/// Dynamic SOCKS5 profiles accurately.
#[test]
fn tunnel_spec_builds_all_three_forwarded_port_types() {
    let local = TunnelProfile {
        tunnel_type: TunnelType::Local,
        local_bind_address: "127.0.0.1".into(),
        local_port: 5432,
        remote_host: "db.internal".into(),
        remote_port: 5432,
        ..Default::default()
    };
    assert_eq!(
        TunnelSpec::from_profile(&local),
        TunnelSpec::Local {
            bind_host: "127.0.0.1".into(),
            bind_port: 5432,
            remote_host: "db.internal".into(),
            remote_port: 5432,
        }
    );

    let remote = TunnelProfile {
        tunnel_type: TunnelType::Remote,
        local_bind_address: "127.0.0.1".into(),
        local_port: 3000,
        remote_host: "*".into(),
        remote_port: 8080,
        ..Default::default()
    };
    assert_eq!(
        TunnelSpec::from_profile(&remote),
        TunnelSpec::Remote {
            remote_bind_host: "0.0.0.0".into(),
            remote_bind_port: 8080,
            local_target_host: "127.0.0.1".into(),
            local_target_port: 3000,
        }
    );

    let dynamic = TunnelProfile {
        tunnel_type: TunnelType::Dynamic,
        local_bind_address: "127.0.0.1".into(),
        local_port: 1080,
        ..Default::default()
    };
    assert_eq!(
        TunnelSpec::from_profile(&dynamic),
        TunnelSpec::DynamicSocks5 {
            bind_host: "127.0.0.1".into(),
            bind_port: 1080,
        }
    );
}

/// Verifies local SCP directory resolution uses a valid configured path and falls back to the
/// user's home directory when unset, blank, or non-existent.
#[test]
fn resolve_default_local_directory_falls_back_to_home_or_uses_configured_folder() {
    let home = dirs::home_dir().expect("home dir");
    assert_eq!(resolve_default_local_directory(None), home);
    assert_eq!(resolve_default_local_directory(Some("   ")), home);
    assert_eq!(
        resolve_default_local_directory(Some(r"Z:\Definitely\DoesNotExist_99999")),
        home
    );

    let tmp = TempDir::new().expect("tempdir");
    let resolved = resolve_default_local_directory(tmp.path().to_str());
    assert!(resolved.is_dir());
}

/// Verifies `TerminalTypeCatalog::COMMON_TYPES` includes all standard `TERM` identifiers.
#[test]
fn terminal_type_catalog_includes_common_terminal_types() {
    let names: HashSet<&str> = TerminalTypeCatalog::COMMON_TYPES
        .iter()
        .map(|t| t.term_name)
        .collect();
    for expected in [
        "xterm-256color",
        "xterm",
        "vt100",
        "vt220",
        "ansi",
        "screen-256color",
        "tmux-256color",
        "linux",
        "dumb",
    ] {
        assert!(names.contains(expected), "missing {expected}");
    }
}

/// Verifies `build_client_config` applies standard defaults for interactive sessions and raises
/// rekey limits, prefers hardware AES ciphers, expands the SSH channel window, and enables
/// `TCP_NODELAY` for bulk file-transfer sessions.
#[test]
fn build_client_config_applies_bulk_transfer_tuning_and_clamps_rekey_limits() {
    let host = HostProfile {
        keep_alive_seconds: 30,
        ..Default::default()
    };

    let interactive = build_client_config(&host, SshSessionProfile::Interactive);
    assert_eq!(interactive.limits.rekey_write_limit, 1usize << 30);
    assert_eq!(interactive.limits.rekey_read_limit, 1usize << 30);
    assert_eq!(interactive.channel_buffer_size, 512);
    assert!(!interactive.nodelay);
    assert_eq!(
        interactive.preferred.cipher.first().map(|c| c.as_ref()),
        Some("chacha20-poly1305@openssh.com")
    );

    let bulk_aes = build_client_config(
        &host,
        SshSessionProfile::BulkTransfer {
            rekey_limit_gb: 4,
            prefer_aes: true,
        },
    );
    assert_eq!(bulk_aes.limits.rekey_write_limit, 4usize << 30);
    assert_eq!(bulk_aes.limits.rekey_read_limit, 4usize << 30);
    assert_eq!(bulk_aes.window_size, BULK_TRANSFER_WINDOW_SIZE);
    assert_eq!(
        bulk_aes.channel_buffer_size,
        BULK_TRANSFER_CHANNEL_BUFFER_SIZE
    );
    assert!(bulk_aes.nodelay);
    assert_eq!(bulk_aes.preferred.cipher.as_ref(), BULK_TRANSFER_CIPHER_ORDER);
    assert_eq!(
        bulk_aes.preferred.cipher.first().map(|c| c.as_ref()),
        Some("aes256-gcm@openssh.com")
    );
    assert_eq!(
        bulk_aes.preferred.cipher.last().map(|c| c.as_ref()),
        Some("chacha20-poly1305@openssh.com")
    );

    // Clamping bounds and `prefer_aes: false` fallback
    let bulk_low = build_client_config(
        &host,
        SshSessionProfile::BulkTransfer {
            rekey_limit_gb: 0,
            prefer_aes: false,
        },
    );
    assert_eq!(bulk_low.limits.rekey_write_limit, 1usize << 30);
    assert_eq!(
        bulk_low.preferred.cipher.first().map(|c| c.as_ref()),
        Some("chacha20-poly1305@openssh.com")
    );

    let bulk_high = build_client_config(
        &host,
        SshSessionProfile::BulkTransfer {
            rekey_limit_gb: 99,
            prefer_aes: true,
        },
    );
    assert_eq!(bulk_high.limits.rekey_write_limit, 16usize << 30);
    assert_eq!(bulk_high.limits.rekey_read_limit, 16usize << 30);
}

/// Verifies legacy C# WinUI 3 `vault.json` files without the new transfer-tuning and resource
/// monitor keys deserialize cleanly with their expected defaults.
#[test]
fn app_settings_defaults_transfer_tuning_when_absent_from_legacy_json() {
    let legacy_json = r#"{"SchemaVersion":1,"Settings":{"FontSize":14}}"#;
    let vault: VaultData = serde_json::from_str(legacy_json).expect("deserialize legacy");
    assert_eq!(vault.settings.transfer_rekey_limit_gb, 4);
    assert!(vault.settings.prefer_aes_for_transfers);
    assert!(vault.settings.show_terminal_resource_monitor);
    assert_eq!(vault.settings.resource_monitor_font_size, 13);
    assert!(vault.settings.enable_truecolor);
}
