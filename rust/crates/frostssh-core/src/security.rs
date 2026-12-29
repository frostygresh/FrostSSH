//! At-rest secret protection for FrostSSH credentials, SSH private keys, and passphrases.
//!
//! # Windows DPAPI & C# Vault Compatibility
//!
//! On Windows, [`WindowsDpapiProtector`] calls `CryptProtectData` and `CryptUnprotectData`
//! scoped to the current user (`dwFlags = 0`, matching .NET's `DataProtectionScope.CurrentUser`)
//! with the exact same `ADDITIONAL_ENTROPY` byte string used by the legacy C# WinUI 3 FrostSSH
//! vault. This allows both clients to read and write the same `vault.json` seamlessly.
//!
//! Sensitive buffers are explicitly zeroized in memory after use, and Win32-allocated DPAPI
//! output buffers (`out_blob.pbData`) are always released via `LocalFree`.

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::Zeroize;

/// Abstraction for protecting and unprotecting sensitive strings (passwords, private keys, passphrases).
///
/// Implementations must be thread-safe (`Send + Sync`) so they can be shared across a [`crate::VaultService`].
pub trait DataProtector: Send + Sync {
    /// Encrypts `plaintext` and returns a Base64-encoded ciphertext payload.
    ///
    /// Empty strings are returned unchanged as `Ok(String::new())`.
    ///
    /// # Errors
    /// Returns an error if the underlying platform protection API fails or input exceeds its length limit.
    fn protect(&self, plaintext: &str) -> Result<String>;

    /// Decrypts a Base64-encoded payload previously produced by [`Self::protect`].
    ///
    /// Empty strings are returned unchanged as `Ok(String::new())`.
    ///
    /// # Errors
    /// Returns an error if Base64 decoding fails, decryption fails (e.g., wrong Windows user or
    /// tampered ciphertext), or the decrypted bytes are not valid UTF-8.
    fn unprotect(&self, protected_base64: &str) -> Result<String>;
}

/// Exact same additional entropy used by the C# FrostSSH vault for full cross-compatibility.
const ADDITIONAL_ENTROPY: &[u8] =
    b"FrostSSH.Vault.DPAPI.v1::7f4c9a1e-8d23-4b6f-9c12-e304a1b5c8d9";

/// Encrypts secrets at rest using Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`)
/// scoped to the current Windows user account.
///
/// On non-Windows targets (used only for cross-platform compilation or CI checks), this falls back
/// to a simple XOR + Base64 obfuscation scheme.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsDpapiProtector;

impl WindowsDpapiProtector {
    /// Creates a new [`WindowsDpapiProtector`] instance.
    pub fn new() -> Self {
        Self
    }
}

#[cfg(windows)]
impl DataProtector for WindowsDpapiProtector {
    fn protect(&self, plaintext: &str) -> Result<String> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }

        use std::ptr;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptProtectData};

        // Copy into an owned mutable buffer so we can pass a mutable pointer to DPAPI
        // and scrub the plaintext bytes immediately after encryption.
        let mut plain_bytes = plaintext.as_bytes().to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(plain_bytes.len())
                .map_err(|_| anyhow!("Secret exceeds maximum DPAPI length"))?,
            pbData: plain_bytes.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: ADDITIONAL_ENTROPY.len() as u32,
            pbData: ADDITIONAL_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: `in_blob` and `entropy_blob` point to valid initialized buffers for the duration
        // of the call; `out_blob` receives a Win32 LocalAlloc buffer on success.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null(),
                0, // DataProtectionScope.CurrentUser
                &mut out_blob,
            )
        };

        // Wipe the temporary plaintext copy regardless of whether DPAPI succeeded.
        plain_bytes.zeroize();

        if ok == 0 {
            return Err(anyhow!(
                "Windows DPAPI CryptProtectData failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        // SAFETY: On non-zero return, `out_blob.pbData` is a valid buffer of `out_blob.cbData`
        // bytes allocated by DPAPI with `LocalAlloc`, which the caller must release via `LocalFree`.
        let result = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let encoded = BASE64.encode(slice);
            LocalFree(out_blob.pbData as _);
            encoded
        };

        Ok(result)
    }

    fn unprotect(&self, protected_base64: &str) -> Result<String> {
        if protected_base64.is_empty() {
            return Ok(String::new());
        }

        use std::ptr;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptUnprotectData};

        let mut cipher_bytes = BASE64
            .decode(protected_base64.trim())
            .context("Failed to decode Base64 DPAPI blob")?;

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(cipher_bytes.len())
                .map_err(|_| anyhow!("Ciphertext exceeds maximum DPAPI length"))?,
            pbData: cipher_bytes.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: ADDITIONAL_ENTROPY.len() as u32,
            pbData: ADDITIONAL_ENTROPY.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: `in_blob` and `entropy_blob` point to valid buffers; `out_blob` is populated
        // with a LocalAlloc-managed plaintext buffer when `CryptUnprotectData` returns non-zero.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &entropy_blob,
                ptr::null_mut(),
                ptr::null(),
                0,
                &mut out_blob,
            )
        };

        if ok == 0 {
            return Err(anyhow!(
                "Windows DPAPI CryptUnprotectData failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        // SAFETY: `out_blob.pbData` is valid for `out_blob.cbData` mutable bytes; zeroize the
        // decrypted plaintext buffer in place before returning it to the OS via `LocalFree`.
        let plaintext = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
            let s = String::from_utf8(slice.to_vec())
                .context("Decrypted DPAPI secret is not valid UTF-8");
            slice.zeroize();
            LocalFree(out_blob.pbData as _);
            s?
        };

        Ok(plaintext)
    }
}

#[cfg(not(windows))]
impl DataProtector for WindowsDpapiProtector {
    fn protect(&self, plaintext: &str) -> Result<String> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        // Fallback obfuscation on non-Windows hosts; Windows builds use real DPAPI.
        let xored: Vec<u8> = plaintext
            .as_bytes()
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ ADDITIONAL_ENTROPY[i % ADDITIONAL_ENTROPY.len()])
            .collect();
        Ok(BASE64.encode(xored))
    }

    fn unprotect(&self, protected_base64: &str) -> Result<String> {
        if protected_base64.is_empty() {
            return Ok(String::new());
        }
        let mut bytes = BASE64
            .decode(protected_base64.trim())
            .context("Failed to decode protected blob")?;
        for (i, b) in bytes.iter_mut().enumerate() {
            *b ^= ADDITIONAL_ENTROPY[i % ADDITIONAL_ENTROPY.len()];
        }
        let s = String::from_utf8(bytes.clone())?;
        bytes.zeroize();
        Ok(s)
    }
}
