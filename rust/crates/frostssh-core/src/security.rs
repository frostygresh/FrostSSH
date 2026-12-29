use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use zeroize::Zeroize;

/// Abstraction for protecting and unprotecting sensitive strings (passwords, private keys, passphrases).
pub trait DataProtector: Send + Sync {
    /// Encrypts `plaintext` and returns a Base64-encoded ciphertext payload.
    fn protect(&self, plaintext: &str) -> Result<String>;

    /// Decrypts a Base64-encoded payload previously produced by [`Self::protect`].
    fn unprotect(&self, protected_base64: &str) -> Result<String>;
}

/// Exact same additional entropy used by the C# FrostSSH vault for full cross-compatibility.
const ADDITIONAL_ENTROPY: &[u8] =
    b"FrostSSH.Vault.DPAPI.v1::7f4c9a1e-8d23-4b6f-9c12-e304a1b5c8d9";

/// Encrypts secrets at rest using Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`)
/// scoped to the current Windows user account.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsDpapiProtector;

impl WindowsDpapiProtector {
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

        plain_bytes.zeroize();

        if ok == 0 {
            return Err(anyhow!(
                "Windows DPAPI CryptProtectData failed: {}",
                std::io::Error::last_os_error()
            ));
        }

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
