use std::fs::{self, File};
use std::io::Read;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::error::{Error, Result};

pub const MAGIC: [u8; 8] = *b"TSIG0001";
pub const VERSION: u8 = 1;
pub const DOMAIN: &[u8] = b"tems-crypt ed25519 detached signature v1";

const SIG_ALG_ED25519: u8 = 0;
const HASH_ALG_BLAKE3: u8 = 0;
const SIGNATURE_FILE_LEN: usize = 8 + 1 + 1 + 1 + 32 + 32 + 32 + 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureFile {
    pub digest: [u8; 32],
    pub public_key: [u8; 32],
    pub fingerprint: [u8; 32],
    pub signature: [u8; 64],
}

impl SignatureFile {
    pub fn new(public_key: [u8; 32], digest: [u8; 32], signature: [u8; 64]) -> Self {
        let fingerprint = fingerprint_for_public_key(&public_key);
        Self {
            digest,
            public_key,
            fingerprint,
            signature,
        }
    }

    pub fn fingerprint_hex(&self) -> String {
        hex::encode(self.fingerprint)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.fingerprint != fingerprint_for_public_key(&self.public_key) {
            return Err(Error::Signature(
                "invalid signature data: fingerprint does not match embedded public key"
                    .to_string(),
            ));
        }
        let mut out = Vec::with_capacity(SIGNATURE_FILE_LEN);
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(SIG_ALG_ED25519);
        out.push(HASH_ALG_BLAKE3);
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.fingerprint);
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 8 {
            return Err(Error::Signature(
                "invalid signature file: file is too short to contain a TSIG header".to_string(),
            ));
        }
        if &data[..8] != MAGIC {
            if data.starts_with(b"TSIG") {
                return Err(Error::Signature(
                    "unsupported signature file format version; recreate the signature with this version"
                        .to_string(),
                ));
            }
            return Err(Error::Signature(
                "invalid signature file: missing TSIG0001 magic header".to_string(),
            ));
        }
        if data.len() < 11 {
            return Err(Error::Signature(
                "invalid signature file: truncated header".to_string(),
            ));
        }
        let version = data[8];
        if version != VERSION {
            return Err(Error::Signature(format!(
                "unsupported signature file version {version}; expected {VERSION}"
            )));
        }
        let sig_alg = data[9];
        if sig_alg != SIG_ALG_ED25519 {
            return Err(Error::Signature(format!(
                "unsupported signature algorithm identifier {sig_alg}; expected Ed25519"
            )));
        }
        let hash_alg = data[10];
        if hash_alg != HASH_ALG_BLAKE3 {
            return Err(Error::Signature(format!(
                "unsupported signed digest algorithm identifier {hash_alg}; expected BLAKE3"
            )));
        }
        if data.len() != SIGNATURE_FILE_LEN {
            return Err(Error::Signature(format!(
                "invalid signature file length: expected {} bytes, got {}",
                SIGNATURE_FILE_LEN,
                data.len()
            )));
        }

        let mut offset = 11;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&data[offset..offset + 64]);

        let expected_fp = fingerprint_for_public_key(&public_key);
        if fingerprint != expected_fp {
            return Err(Error::Signature(
                "signature file integrity check failed: fingerprint does not match embedded public key"
                    .to_string(),
            ));
        }

        Ok(Self {
            digest,
            public_key,
            fingerprint,
            signature,
        })
    }
}

pub fn fingerprint_for_public_key(public_key: &[u8; 32]) -> [u8; 32] {
    let hash = blake3::hash(public_key);
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_bytes());
    out
}

pub fn compute_file_digest(path: &str) -> Result<[u8; 32]> {
    let mut file = File::open(path)
        .map_err(|e| Error::Signature(format!("Unable to open input file '{path}': {e}")))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN);
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| Error::Signature(format!("Unable to read input file '{path}': {e}")))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let hash = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_bytes());
    Ok(out)
}

pub fn sign_file(input_path: &str, secret_key: &[u8]) -> Result<SignatureFile> {
    if secret_key.len() != 32 {
        return Err(Error::Signature(format!(
            "invalid Ed25519 private key length: expected 32 bytes, got {}",
            secret_key.len()
        )));
    }
    let secret_bytes: [u8; 32] = secret_key
        .try_into()
        .map_err(|_| Error::Signature("invalid Ed25519 private key length".to_string()))?;
    let signing_key = SigningKey::from_bytes(&secret_bytes);
    let digest = compute_file_digest(input_path)?;
    let signature = signing_key.sign(&digest);
    let public_key = signing_key.verifying_key().to_bytes();
    Ok(SignatureFile::new(public_key, digest, signature.to_bytes()))
}

pub fn verify_file_signature(
    input_path: &str,
    signature_file: &SignatureFile,
    public_key: &[u8],
) -> Result<()> {
    if public_key.len() != 32 {
        return Err(Error::Signature(format!(
            "invalid Ed25519 public key length: expected 32 bytes, got {}",
            public_key.len()
        )));
    }
    let public_bytes: [u8; 32] = public_key
        .try_into()
        .map_err(|_| Error::Signature("invalid Ed25519 public key length".to_string()))?;
    if signature_file.public_key != public_bytes {
        return Err(Error::Signature(
            "signature was not created by the provided public key".to_string(),
        ));
    }
    let expected_fp = fingerprint_for_public_key(&public_bytes);
    if signature_file.fingerprint != expected_fp {
        return Err(Error::Signature(
            "signature file integrity check failed: fingerprint does not match public key"
                .to_string(),
        ));
    }

    let verifying_key = VerifyingKey::from_bytes(&public_bytes)
        .map_err(|e| Error::Signature(format!("invalid Ed25519 public key: {e}")))?;
    let digest = compute_file_digest(input_path)?;
    if digest != signature_file.digest {
        return Err(Error::Signature(
            "signed file content does not match the signature digest: the file has been modified"
                .to_string(),
        ));
    }
    let signature = Signature::from_bytes(&signature_file.signature);
    verifying_key
        .verify(&digest, &signature)
        .map_err(|_| Error::Signature("Ed25519 signature verification failed".to_string()))?;
    Ok(())
}

pub fn save_signature_file(path: &str, signature: &SignatureFile) -> Result<()> {
    fs::write(path, signature.to_bytes()?)
        .map_err(|e| Error::Signature(format!("Unable to write signature file '{path}': {e}")))?;
    Ok(())
}

pub fn load_signature_file(path: &str) -> Result<SignatureFile> {
    let data = fs::read(path)
        .map_err(|e| Error::Signature(format!("Unable to read signature file '{path}': {e}")))?;
    SignatureFile::from_bytes(&data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempFile(std::path::PathBuf);

    impl TempFile {
        fn new(name: &str) -> Self {
            let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "tems-crypt-sig-test-{}-{}-{}",
                std::process::id(),
                unique,
                name
            ));
            Self(path)
        }

        fn str(&self) -> &str {
            self.0.to_str().unwrap()
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn test_key() -> (Vec<u8>, Vec<u8>) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        (
            signing.to_bytes().to_vec(),
            signing.verifying_key().to_bytes().to_vec(),
        )
    }

    #[test]
    fn signs_and_verifies_file() {
        let file = TempFile::new("input");
        fs::write(&file.0, b"message to sign").unwrap();
        let (private, public) = test_key();

        let signature = sign_file(file.str(), &private).unwrap();
        verify_file_signature(file.str(), &signature, &public).unwrap();

        let bytes = signature.to_bytes().unwrap();
        let parsed = SignatureFile::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, signature);
        verify_file_signature(file.str(), &parsed, &public).unwrap();
    }

    #[test]
    fn rejects_modified_file() {
        let file = TempFile::new("modified");
        fs::write(&file.0, b"original content").unwrap();
        let (private, public) = test_key();
        let signature = sign_file(file.str(), &private).unwrap();

        fs::write(&file.0, b"tampered content").unwrap();
        let error = verify_file_signature(file.str(), &signature, &public).unwrap_err();
        assert!(matches!(error, Error::Signature(message) if message.contains("modified")));
    }

    #[test]
    fn rejects_wrong_public_key_and_corrupted_signature() {
        let file = TempFile::new("wrongkey");
        fs::write(&file.0, b"payload").unwrap();
        let (private, _) = test_key();
        let signature = sign_file(file.str(), &private).unwrap();

        let other_signing = SigningKey::from_bytes(&[9u8; 32]);
        let other_public = other_signing.verifying_key().to_bytes();
        let error = verify_file_signature(file.str(), &signature, &other_public).unwrap_err();
        assert!(matches!(error, Error::Signature(message) if message.contains("not created")));

        let (_, public) = test_key();
        let mut corrupted = signature.clone();
        corrupted.signature[0] ^= 0xFF;
        let error = verify_file_signature(file.str(), &corrupted, &public).unwrap_err();
        assert!(matches!(error, Error::Signature(message) if message.contains("verification failed")));
    }

    #[test]
    fn rejects_invalid_signature_file_format() {
        let mut bytes = SignatureFile::new([1u8; 32], [2u8; 32], [3u8; 64])
            .to_bytes()
            .unwrap();
        bytes[0] = b'X';
        assert!(SignatureFile::from_bytes(&bytes).is_err());

        let mut bytes = SignatureFile::new([1u8; 32], [2u8; 32], [3u8; 64])
            .to_bytes()
            .unwrap();
        bytes.pop();
        assert!(SignatureFile::from_bytes(&bytes).is_err());

        let mut bytes = SignatureFile::new([1u8; 32], [2u8; 32], [3u8; 64])
            .to_bytes()
            .unwrap();
        bytes[11] ^= 1; // digest byte: corrupted digest is still structurally valid, but
        assert!(SignatureFile::from_bytes(&bytes).is_ok());

        let mut bytes = SignatureFile::new([1u8; 32], [2u8; 32], [3u8; 64])
            .to_bytes()
            .unwrap();
        bytes[8] = 99;
        assert!(SignatureFile::from_bytes(&bytes).is_err());
    }
}
