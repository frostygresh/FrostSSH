use anyhow::{Context, Result, anyhow};
use rand::rngs::OsRng;
use ssh_key::private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair};
use ssh_key::{Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey};

use crate::models::SshKeyAlgorithm;

/// Result of generating a new OpenSSH key pair.
#[derive(Debug, Clone)]
pub struct GeneratedSshKeyPair {
    pub algorithm_display: String,
    pub public_key_open_ssh: String,
    pub private_key_open_ssh: String,
    pub fingerprint_sha256: String,
    pub comment: String,
    pub has_passphrase: bool,
}

/// Metadata extracted by validating an imported OpenSSH/PEM/PKCS8/PPK private key.
#[derive(Debug, Clone)]
pub struct ImportedSshKeyInfo {
    pub algorithm_display: String,
    pub public_key_open_ssh: String,
    pub fingerprint_sha256: String,
    pub has_passphrase: bool,
}

/// Generates standards-compliant OpenSSH v1 key pairs (Ed25519, RSA, ECDSA) with optional
/// bcrypt + AES-256-CTR passphrase encryption, and validates/imports existing SSH private keys.
#[derive(Debug, Default, Clone, Copy)]
pub struct SshKeyGeneratorService;

impl SshKeyGeneratorService {
    pub fn new() -> Self {
        Self
    }

    /// Generates a new OpenSSH v1 key pair using `algorithm`, optionally encrypted with `passphrase`.
    pub fn generate(
        &self,
        algorithm: SshKeyAlgorithm,
        comment: &str,
        passphrase: Option<&str>,
    ) -> Result<GeneratedSshKeyPair> {
        let comment_clean = comment.trim().to_string();
        let clean_passphrase = passphrase.filter(|p| !p.is_empty());

        let mut rng = OsRng;
        let keypair_data = match algorithm {
            SshKeyAlgorithm::Ed25519 => KeypairData::Ed25519(Ed25519Keypair::random(&mut rng)),
            SshKeyAlgorithm::Rsa2048 => {
                KeypairData::Rsa(RsaKeypair::random(&mut rng, 2048).context("RSA-2048 keygen failed")?)
            }
            SshKeyAlgorithm::Rsa3072 => {
                KeypairData::Rsa(RsaKeypair::random(&mut rng, 3072).context("RSA-3072 keygen failed")?)
            }
            SshKeyAlgorithm::Rsa4096 => {
                KeypairData::Rsa(RsaKeypair::random(&mut rng, 4096).context("RSA-4096 keygen failed")?)
            }
            SshKeyAlgorithm::EcdsaP256 => {
                KeypairData::Ecdsa(EcdsaKeypair::random(&mut rng, EcdsaCurve::NistP256)?)
            }
            SshKeyAlgorithm::EcdsaP384 => {
                KeypairData::Ecdsa(EcdsaKeypair::random(&mut rng, EcdsaCurve::NistP384)?)
            }
            SshKeyAlgorithm::EcdsaP521 => {
                KeypairData::Ecdsa(EcdsaKeypair::random(&mut rng, EcdsaCurve::NistP521)?)
            }
        };

        let mut private_key =
            PrivateKey::new(keypair_data, comment_clean.clone()).context("Failed to construct OpenSSH private key")?;

        let public_key_open_ssh = private_key
            .public_key()
            .to_openssh()
            .context("Failed to format OpenSSH public key")?;
        let fingerprint_sha256 = private_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();

        let has_passphrase = if let Some(pass) = clean_passphrase {
            private_key = private_key
                .encrypt(&mut rng, pass)
                .context("Failed to encrypt OpenSSH private key with passphrase")?;
            true
        } else {
            false
        };

        let private_key_open_ssh = private_key
            .to_openssh(LineEnding::LF)
            .context("Failed to encode OpenSSH private key PEM")?
            .to_string();

        Ok(GeneratedSshKeyPair {
            algorithm_display: algorithm.display_name().to_string(),
            public_key_open_ssh,
            private_key_open_ssh,
            fingerprint_sha256,
            comment: comment_clean,
            has_passphrase,
        })
    }

    /// Parses an existing OpenSSH, PEM, PKCS#8, or PuTTY PPK private key via `russh` to validate it
    /// and derive its public key and SHA-256 fingerprint.
    pub fn inspect_and_validate_private_key(
        &self,
        private_key_text: &str,
        passphrase: Option<&str>,
    ) -> Result<ImportedSshKeyInfo> {
        let trimmed = private_key_text.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("Private key text cannot be empty."));
        }

        let clean_passphrase = passphrase.filter(|p| !p.is_empty());
        let key = russh::keys::decode_secret_key(trimmed, clean_passphrase)
            .map_err(|e| anyhow!("Failed to decode private key: {e}"))?;

        let pub_key = key.public_key();
        let public_key_open_ssh = pub_key
            .to_openssh()
            .map_err(|e| anyhow!("Failed to format public key: {e}"))?;
        let fingerprint_sha256 = pub_key
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();

        let algo_display = match pub_key.algorithm() {
            russh::keys::Algorithm::Ed25519 => "Ed25519".to_string(),
            russh::keys::Algorithm::Rsa { .. } => "RSA".to_string(),
            russh::keys::Algorithm::Ecdsa { curve } => match curve {
                russh::keys::EcdsaCurve::NistP256 => "ECDSA P-256".to_string(),
                russh::keys::EcdsaCurve::NistP384 => "ECDSA P-384".to_string(),
                russh::keys::EcdsaCurve::NistP521 => "ECDSA P-521".to_string(),
            },
            other => other.as_str().to_string(),
        };

        Ok(ImportedSshKeyInfo {
            algorithm_display: algo_display,
            public_key_open_ssh,
            fingerprint_sha256,
            has_passphrase: clean_passphrase.is_some(),
        })
    }

    /// Computes the standard OpenSSH unpadded Base64 SHA-256 fingerprint (`SHA256:...`)
    /// of a raw wire-encoded public key blob.
    pub fn compute_sha256_fingerprint(public_key_blob: &[u8]) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        use sha2::{Digest, Sha256};

        let digest = Sha256::digest(public_key_blob);
        format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
    }

    pub fn algorithm_from_openssh_type(key_type: &str) -> Option<Algorithm> {
        Algorithm::new(key_type).ok()
    }
}
