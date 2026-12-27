use crate::error::{Result, Error};
use pqcrypto_kyber::kyber768::{
    self, PublicKey, SecretKey, Ciphertext,
};
use pqcrypto_traits::kem::{PublicKey as PKT, SecretKey as SKT, Ciphertext as CiphertextTrait, SharedSecret as SharedSecretTrait};
use zeroize::{Zeroize, Zeroizing};

// Constants for Kyber-768
pub const PUBLIC_KEY_BYTES: usize = 1184;
pub const SECRET_KEY_BYTES: usize = 2400;
pub const CIPHERTEXT_BYTES: usize = 1088;
pub const SHARED_SECRET_BYTES: usize = 32;

/// Kyber key pair (post-quantum)
pub struct KyberKeyPair {
    pub public_key: Zeroizing<Vec<u8>>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

impl Drop for KyberKeyPair {
    fn drop(&mut self) {
        self.public_key.zeroize();
        self.secret_key.zeroize();
    }
}

/// Generate a Kyber-768 key pair
pub fn generate_keypair() -> Result<KyberKeyPair> {
    let (pk, sk) = kyber768::keypair();
    
    Ok(KyberKeyPair {
        public_key: Zeroizing::new(pk.as_bytes().to_vec()),
        secret_key: Zeroizing::new(sk.as_bytes().to_vec()),
    })
}

/// Encapsulate a shared secret with the recipient's public key
/// Returns (ciphertext, shared_secret)
pub fn encapsulate(public_key_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    if public_key_bytes.len() != PUBLIC_KEY_BYTES {
        return Err(Error::InvalidParams(format!(
            "Invalid public key size: expected {}, got {}",
            PUBLIC_KEY_BYTES,
            public_key_bytes.len()
        )));
    }
    
    let public_key = PublicKey::from_bytes(public_key_bytes)
        .map_err(|e| Error::Crypto(format!("Invalid Kyber public key: {}", e)))?;
    
    let (shared_secret, ciphertext) = kyber768::encapsulate(&public_key);
    
    Ok((
        ciphertext.as_bytes().to_vec(),
        Zeroizing::new(shared_secret.as_bytes().to_vec()),
    ))
}

/// Decapsulate a shared secret with the private key
pub fn decapsulate(ciphertext_bytes: &[u8], secret_key_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext_bytes.len() != CIPHERTEXT_BYTES {
        return Err(Error::InvalidParams(format!(
            "Invalid ciphertext size: expected {}, got {}",
            CIPHERTEXT_BYTES,
            ciphertext_bytes.len()
        )));
    }
    
    if secret_key_bytes.len() != SECRET_KEY_BYTES {
        return Err(Error::InvalidParams(format!(
            "Invalid secret key size: expected {}, got {}",
            SECRET_KEY_BYTES,
            secret_key_bytes.len()
        )));
    }
    
    let ciphertext = Ciphertext::from_bytes(ciphertext_bytes)
        .map_err(|e| Error::Crypto(format!("Invalid Kyber ciphertext: {}", e)))?;
    
    let secret_key = SecretKey::from_bytes(secret_key_bytes)
        .map_err(|e| Error::Crypto(format!("Invalid Kyber secret key: {}", e)))?;
    
    let shared_secret = kyber768::decapsulate(&ciphertext, &secret_key);
    
    Ok(Zeroizing::new(shared_secret.as_bytes().to_vec()))
}

/// Convert a shared secret into a symmetric encryption key
pub fn shared_secret_to_symmetric_key(shared_secret: &[u8], salt: &[u8]) -> Vec<u8> {
    use blake3;
    
    let mut hasher = blake3::Hasher::new();
    hasher.update(shared_secret);
    hasher.update(salt);
    hasher.update(b"kyber-derived-key");
    
    hasher.finalize().as_bytes().to_vec()
}

/// Save a Kyber key in the standardized format
pub fn save_key(key_bytes: &[u8], path: &str, key_type: &str) -> Result<()> {
    use std::fs;
    use base64::engine::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    
    let header = format!("-----BEGIN KYBER {} KEY-----\n", key_type);
    let footer = format!("\n-----END KYBER {} KEY-----\n", key_type);
    
    let encoded = STANDARD.encode(key_bytes);
    
    // Format into lines of 64 characters
    let formatted: String = encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    
    let pem = format!("{}{}{}", header, formatted, footer);
    fs::write(path, pem)?;
    
    Ok(())
}

/// Load a Kyber key in PEM format
pub fn load_key_from_pem(path: &str, key_type: &str) -> Result<Vec<u8>> {
    use std::fs;
    use base64::engine::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    
    let content = fs::read_to_string(path)?;
    let _expected_header = format!("-----BEGIN KYBER {} KEY-----", key_type);
    let _expected_footer = format!("-----END KYBER {} KEY-----", key_type);
    
    let lines: Vec<&str> = content
        .lines()
        .filter(|line| {
            !line.starts_with("-----BEGIN") && 
            !line.starts_with("-----END") &&
            !line.is_empty()
        })
        .collect();
    
    let base64_data = lines.join("");
    
    STANDARD.decode(&base64_data)
        .map_err(|e| Error::InvalidFormat(format!("Invalid PEM data: {}", e)))
}

