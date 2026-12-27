use crate::compression;
use crate::error::{Error, Result};
use crate::hashing;
use crate::header::{
    AuthType, CompressionInfo, EncryptionMode, FileHeader, HashAlgo, RecipientInfo,
    RecipientKeyType,
};
use crate::kdf;
use crate::keyfile::KeyType;
use crate::pqc;
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};
use rand::RngCore;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use chacha20poly1305::ChaCha20Poly1305;
use rand::rngs::OsRng;

pub fn encrypt_file(
    input_path: &str,
    output_path: &str,
    key_material: &[u8],
    auth_type: AuthType,
    symmetric_algo: &str,
    _asymmetric_algo: Option<&str>,
    _recipient: Option<&str>,
    compression_algo: &str,
    compress_level: u32,
    kdf_algo: &str,
    kdf_params: Option<&str>,
    integrity_algo: &str,
    preserve_mode: bool,
    preserve_timestamps: bool,
    progress: bool,
) -> Result<()> {
    let input_file = File::open(input_path)?;
    let metadata = input_file.metadata()?;
    let original_size = metadata.len();
    
    // Read the original data
    let mut input_reader = BufReader::new(input_file);
    let mut original_data = Vec::new();
    input_reader.read_to_end(&mut original_data)?;
    
    // Generate the header
    let mut header = FileHeader::new();
    header.encryption_mode = match auth_type {
        AuthType::Password => EncryptionMode::SymmetricPassword,
        AuthType::KeyFile => EncryptionMode::SymmetricKey,
        AuthType::Asymmetric => EncryptionMode::AsymmetricRecipients,
        AuthType::None => {
            return Err(Error::InvalidParams(
                "An authentication mode is required for encryption".to_string(),
            ))
        }
    };
    header.auth_type = auth_type;
    header.algorithm = symmetric_algo.to_string();
    header.original_size = original_size;
    if let Some(name) = Path::new(input_path).file_name() {
        header.original_name = Some(name.to_string_lossy().to_string());
    }
    
    if preserve_mode {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            header.original_mode = Some(metadata.mode());
        }
    }
    
    if preserve_timestamps {
        if let Ok(modified) = metadata.modified() {
            header.original_modified = Some(modified.into());
        }
    }
    
    // Generate the IV (and the salt only in password mode).
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    header.iv = iv;

    let key = match auth_type {
        AuthType::Password => {
            let mut salt = [0u8; 32];
            OsRng.fill_bytes(&mut salt);
            header.salt = Some(salt);
            let parsed_kdf = kdf::parse_params(kdf_algo, kdf_params)?;
            let derived = kdf::derive_key(key_material, &salt, &parsed_kdf)?;
            header.key_derivation = Some(parsed_kdf);
            derived
        }
        AuthType::KeyFile => {
            if key_material.len() != 32 {
                return Err(Error::Key(format!(
                    "symmetric key-file mode requires a 32-byte key (got {} bytes); use an aes-256 or chacha20 key",
                    key_material.len()
                )));
            }
            header.salt = None;
            header.key_derivation = None;
            key_material.to_vec()
        }
        _ => {
            return Err(Error::InvalidParams(
                "unsupported authentication mode for symmetric encryption".to_string(),
            ))
        }
    };
    
    // Compression if requested
    let data_to_encrypt = if compression_algo != "none" {
        if progress {
            eprintln!("Compressing with {}...", compression_algo);
        }
        
        let compressed = compression::compress_data(&original_data, compression_algo, compress_level as i32)?;
        
        header.compression = Some(CompressionInfo {
            algorithm: compression_algo.to_string(),
            level: compress_level,
            original_size,
            compressed_size: compressed.len() as u64,
        });
        
        compressed
    } else {
        original_data
    };
    
    // Compute the hash if requested (after compression)
    if integrity_algo != "none" {
        let hash = hashing::hash_data(&data_to_encrypt, integrity_algo, &[], None)?;
        header.original_hash = Some((hash_algo_from_str(integrity_algo)?, hash));
    }
    
    // Encrypt the data
    if progress {
        eprintln!("Encrypting with {}...", symmetric_algo);
    }
    
    let ciphertext = match symmetric_algo {
        "aes-256-gcm" => encrypt_aes_gcm(&data_to_encrypt, &key, &iv)?,
        "chacha20" => encrypt_chacha20(&data_to_encrypt, &key, &iv)?,
        _ => return Err(Error::UnsupportedAlgorithm(symmetric_algo.to_string())),
    };
    
    // Write the header AND the encrypted data to the same file
    let mut final_file = File::create(output_path)?;
    header.write_to_file(&mut final_file)?;
    final_file.write_all(&ciphertext)?;
    final_file.flush()?;
    
    if progress {
        eprintln!("Encryption completed ({} bytes -> {} bytes)", original_size, ciphertext.len());
    }
    
    Ok(())
}

pub fn decrypt_file(
    input_path: &str,
    output_path: &str,
    key_material: &[u8],
    no_decompress: bool,
    verify_integrity: bool,
    restore_mode: bool,
    restore_timestamps: bool,
    progress: bool,
) -> Result<()> {
    // Read the header and retrieve the file with the cursor positioned after the header
    let (header, mut input_file) = FileHeader::read_from_file(input_path)?;
    
    if progress {
        eprintln!("File: {}, Algorithm: {}, Original size: {}, Header size: {}", 
            header.original_name.as_deref().unwrap_or("unknown"),
            header.algorithm,
            header.original_size,
            header.header_size
        );
    }
    
    // Derive the key according to the mode and parameters stored in the header.
    let key = derive_decryption_key(&header, key_material)?;
    
    // Read the encrypted data (the cursor is already after the header)
    let mut ciphertext = Vec::new();
    input_file.read_to_end(&mut ciphertext)?;
    
    if progress {
        eprintln!("Read {} bytes of encrypted data", ciphertext.len());
    }
    
    // Decrypt
    if progress {
        eprintln!("Decrypting...");
    }
    
    let decrypted_data = match header.algorithm.as_str() {
        "aes-256-gcm" => decrypt_aes_gcm(&ciphertext, &key, &header.iv)?,
        "chacha20" => decrypt_chacha20(&ciphertext, &key, &header.iv)?,
        algo => return Err(Error::UnsupportedAlgorithm(algo.to_string())),
    };
    
    if progress {
        eprintln!("Decrypted {} bytes", decrypted_data.len());
    }
    
    // Verify integrity if requested
    if verify_integrity {
        if let Some((hash_algo, expected_hash)) = &header.original_hash {
            if progress {
                eprintln!("Verifying integrity...");
            }
            let actual_hash = hashing::hash_data(&decrypted_data, hash_algo_to_str(hash_algo)?, &[], None)?;
            if actual_hash != *expected_hash {
                return Err(Error::IntegrityCheckFailed);
            }
            if progress {
                eprintln!("Integrity verified");
            }
        }
    }
    
    // Decompress if necessary
    let final_data = if let Some(comp) = &header.compression {
        if no_decompress {
            if progress {
                eprintln!("Skipping decompression (--no-decompress)");
            }
            decrypted_data
        } else {
            if progress {
                eprintln!("Decompressing with {}...", comp.algorithm);
            }
            compression::decompress_data(&decrypted_data, &comp.algorithm)?
        }
    } else {
        decrypted_data
    };
    
    // Create the parent directory if necessary
    if let Some(parent) = Path::new(output_path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    
    // Write the final file
    std::fs::write(output_path, &final_data)?;
    
    // Restore metadata if requested
    if restore_mode {
        if let Some(mode) = header.original_mode {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perm = std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions(output_path, perm)?;
            }
        }
    }
    
    if restore_timestamps {
        if let Some(modified) = header.original_modified {
            let filetime = filetime::FileTime::from_system_time(modified.into());
            filetime::set_file_times(output_path, filetime, filetime)?;
        }
    }
    
    if progress {
        eprintln!("Decryption completed!");
    }
    
    Ok(())
}

// Recipient-based encryption (X25519, RSA-OAEP, Kyber-768)

#[derive(Debug, Clone)]
pub struct RecipientPublicKey {
    pub key_type: KeyType,
    pub public_key: Vec<u8>,
}

const X25519_CEK_WRAP_CONTEXT: &str = "tems-crypt x25519 cek wrap v1";
const KYBER_CEK_WRAP_CONTEXT: &str = "tems-crypt kyber768 cek wrap v1";
const CEK_WRAP_AAD_DOMAIN: &[u8] = b"tems-crypt cek wrap v1";

fn blake3_fingerprint(data: &[u8]) -> String {
    hex::encode(blake3::hash(data).as_bytes())
}

fn cek_wrap_aad(recipient_type: RecipientKeyType, fingerprint: &str) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(CEK_WRAP_AAD_DOMAIN);
    aad.push(0);
    aad.extend_from_slice(recipient_type.as_str().as_bytes());
    aad.push(0);
    aad.extend_from_slice(fingerprint.as_bytes());
    aad
}

fn wrap_cek_aead(
    wrapping_key: &[u8; 32],
    cek: &[u8; 32],
    aad: &[u8],
) -> Result<([u8; 12], Vec<u8>)> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(wrapping_key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: cek,
                aad,
            },
        )
        .map_err(|_| Error::Crypto("failed to wrap content encryption key".to_string()))?;
    Ok((nonce, ciphertext))
}

fn unwrap_cek_aead(
    wrapping_key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<[u8; 32]> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(wrapping_key));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::Key("failed to unwrap content key with this private key".to_string()))?;
    if plaintext.len() != 32 {
        return Err(Error::InvalidFormat(format!(
            "invalid wrapped content key length: expected 32 bytes, got {}",
            plaintext.len()
        )));
    }
    let mut cek = [0u8; 32];
    cek.copy_from_slice(&plaintext);
    Ok(cek)
}

fn x25519_wrapping_key(
    shared_secret: &[u8],
    ephemeral_public: &[u8; 32],
    recipient_public: &[u8; 32],
) -> [u8; 32] {
    let mut material = Vec::with_capacity(96);
    material.extend_from_slice(shared_secret);
    material.extend_from_slice(ephemeral_public);
    material.extend_from_slice(recipient_public);
    blake3::derive_key(X25519_CEK_WRAP_CONTEXT, &material)
}

fn kyber_wrapping_key(shared_secret: &[u8], kem_ciphertext: &[u8]) -> [u8; 32] {
    let mut material = Vec::with_capacity(shared_secret.len() + kem_ciphertext.len());
    material.extend_from_slice(shared_secret);
    material.extend_from_slice(kem_ciphertext);
    blake3::derive_key(KYBER_CEK_WRAP_CONTEXT, &material)
}

fn rsa_public_from_bytes(bytes: &[u8]) -> Result<rsa::RsaPublicKey> {
    use rsa::pkcs8::DecodePublicKey;
    rsa::RsaPublicKey::from_public_key_der(bytes)
        .map_err(|e| Error::Key(format!("invalid RSA public key: {e}")))
}

fn rsa_private_from_bytes(bytes: &[u8]) -> Result<rsa::RsaPrivateKey> {
    use rsa::pkcs8::DecodePrivateKey;
    rsa::RsaPrivateKey::from_pkcs8_der(bytes)
        .map_err(|e| Error::Key(format!("invalid RSA private key: {e}")))
}

fn wrap_recipient_cek(
    recipient: &RecipientPublicKey,
    cek: &[u8; 32],
) -> Result<RecipientInfo> {
    let recipient_key_type = RecipientKeyType::from_key_type(recipient.key_type)?;
    match recipient.key_type {
        KeyType::X25519 => {
            use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
            if recipient.public_key.len() != 32 {
                return Err(Error::Key(format!(
                    "invalid x25519 public key length: expected 32 bytes, got {}",
                    recipient.public_key.len()
                )));
            }
            let recipient_public: [u8; 32] = recipient
                .public_key
                .as_slice()
                .try_into()
                .expect("length checked above");
            let recipient_pub = X25519PublicKey::from(recipient_public);
            let ephemeral_secret = X25519StaticSecret::random_from_rng(OsRng);
            let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);
            let shared = ephemeral_secret.diffie_hellman(&recipient_pub);
            if shared.as_bytes().iter().all(|&b| b == 0) {
                return Err(Error::Crypto(
                    "invalid x25519 recipient public key (non-contributory shared secret)"
                        .to_string(),
                ));
            }
            let ephemeral_bytes = ephemeral_public.to_bytes();
            let wrapping_key =
                x25519_wrapping_key(shared.as_bytes(), &ephemeral_bytes, &recipient_public);
            let fingerprint = blake3_fingerprint(&recipient.public_key);
            let aad = cek_wrap_aad(recipient_key_type, &fingerprint);
            let (nonce, encrypted_key) = wrap_cek_aead(&wrapping_key, cek, &aad)?;
            Ok(RecipientInfo {
                key_type: recipient_key_type,
                public_key_fingerprint: fingerprint,
                encrypted_key,
                ephemeral_public_key: Some(ephemeral_bytes),
                nonce: Some(nonce),
                kem_ciphertext: None,
            })
        }
        KeyType::Rsa2048 | KeyType::Rsa4096 => {
            let public_key = rsa_public_from_bytes(&recipient.public_key)?;
            let mut rng = OsRng;
            let padding = rsa::Oaep::new::<sha2::Sha256>();
            let encrypted_key = public_key
                .encrypt(&mut rng, padding, cek)
                .map_err(|e| Error::Crypto(format!("RSA-OAEP wrapping failed: {e}")))?;
            Ok(RecipientInfo {
                key_type: recipient_key_type,
                public_key_fingerprint: blake3_fingerprint(&recipient.public_key),
                encrypted_key,
                ephemeral_public_key: None,
                nonce: None,
                kem_ciphertext: None,
            })
        }
        KeyType::Kyber768 => {
            let (kem_ciphertext, shared_secret) = pqc::encapsulate(&recipient.public_key)?;
            let wrapping_key = kyber_wrapping_key(shared_secret.as_slice(), &kem_ciphertext);
            let fingerprint = blake3_fingerprint(&recipient.public_key);
            let aad = cek_wrap_aad(recipient_key_type, &fingerprint);
            let (nonce, encrypted_key) = wrap_cek_aead(&wrapping_key, cek, &aad)?;
            Ok(RecipientInfo {
                key_type: recipient_key_type,
                public_key_fingerprint: fingerprint,
                encrypted_key,
                ephemeral_public_key: None,
                nonce: Some(nonce),
                kem_ciphertext: Some(kem_ciphertext),
            })
        }
        KeyType::Ed25519 => Err(Error::InvalidParams(
            "Ed25519 is a signature algorithm and cannot be used for encryption; use an X25519, RSA or Kyber public key".to_string(),
        )),
        other => Err(Error::InvalidParams(format!(
            "key type {} cannot be used as an encryption recipient",
            other.as_str()
        ))),
    }
}

fn unwrap_recipient_cek(
    recipient: &RecipientInfo,
    private_key_type: KeyType,
    private_key: &[u8],
) -> Result<[u8; 32]> {
    match recipient.key_type {
        RecipientKeyType::X25519 => {
            use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
            if private_key_type != KeyType::X25519 {
                return Err(Error::Key("recipient requires an X25519 private key".to_string()));
            }
            if private_key.len() != 32 {
                return Err(Error::Key(format!(
                    "invalid x25519 private key length: expected 32 bytes, got {}",
                    private_key.len()
                )));
            }
            let secret_bytes: [u8; 32] = private_key
                .try_into()
                .map_err(|_| Error::Key("invalid x25519 private key length".to_string()))?;
            let secret = X25519StaticSecret::from(secret_bytes);
            let recipient_public = X25519PublicKey::from(&secret);
            let fingerprint = blake3_fingerprint(recipient_public.as_bytes());
            if fingerprint != recipient.public_key_fingerprint {
                return Err(Error::Key(
                    "private key does not match this recipient entry".to_string(),
                ));
            }
            let ephemeral_bytes = recipient.ephemeral_public_key.ok_or_else(|| {
                Error::InvalidFormat(
                    "x25519 recipient entry is missing its ephemeral public key".to_string(),
                )
            })?;
            let nonce = recipient.nonce.ok_or_else(|| {
                Error::InvalidFormat("x25519 recipient entry is missing its wrap nonce".to_string())
            })?;
            let ephemeral_public = X25519PublicKey::from(ephemeral_bytes);
            let shared = secret.diffie_hellman(&ephemeral_public);
            let wrapping_key = x25519_wrapping_key(
                shared.as_bytes(),
                &ephemeral_bytes,
                recipient_public.as_bytes(),
            );
            let aad = cek_wrap_aad(recipient.key_type, &recipient.public_key_fingerprint);
            unwrap_cek_aead(&wrapping_key, &nonce, &recipient.encrypted_key, &aad)
        }
        RecipientKeyType::Rsa2048 | RecipientKeyType::Rsa4096 => {
            let expected_matches = matches!(
                (recipient.key_type, private_key_type),
                (RecipientKeyType::Rsa2048, KeyType::Rsa2048)
                    | (RecipientKeyType::Rsa4096, KeyType::Rsa4096)
            );
            if !expected_matches {
                return Err(Error::Key(
                    "recipient RSA key type does not match the provided private key".to_string(),
                ));
            }
            let private_key = rsa_private_from_bytes(private_key)?;
            let plaintext = private_key
                .decrypt(rsa::Oaep::new::<sha2::Sha256>(), &recipient.encrypted_key)
                .map_err(|_| {
                    Error::Key("RSA-OAEP unwrap failed with this private key".to_string())
                })?;
            if plaintext.len() != 32 {
                return Err(Error::InvalidFormat(format!(
                    "invalid wrapped content key length: expected 32 bytes, got {}",
                    plaintext.len()
                )));
            }
            let mut cek = [0u8; 32];
            cek.copy_from_slice(&plaintext);
            Ok(cek)
        }
        RecipientKeyType::Kyber768 => {
            if private_key_type != KeyType::Kyber768 {
                return Err(Error::Key("recipient requires a Kyber-768 private key".to_string()));
            }
            let kem_ciphertext = recipient.kem_ciphertext.as_ref().ok_or_else(|| {
                Error::InvalidFormat(
                    "kyber recipient entry is missing its KEM ciphertext".to_string(),
                )
            })?;
            let nonce = recipient.nonce.ok_or_else(|| {
                Error::InvalidFormat("kyber recipient entry is missing its wrap nonce".to_string())
            })?;
            let shared_secret = pqc::decapsulate(kem_ciphertext, private_key)?;
            let wrapping_key = kyber_wrapping_key(shared_secret.as_slice(), kem_ciphertext);
            let aad = cek_wrap_aad(recipient.key_type, &recipient.public_key_fingerprint);
            unwrap_cek_aead(&wrapping_key, &nonce, &recipient.encrypted_key, &aad)
        }
    }
}

fn unwrap_content_key(
    header: &FileHeader,
    private_key_type: KeyType,
    private_key: &[u8],
) -> Result<[u8; 32]> {
    let recipients = header.recipients.as_ref().ok_or_else(|| {
        Error::InvalidFormat("recipient-encrypted file has no recipient entries".to_string())
    })?;
    let expected_type = RecipientKeyType::from_key_type(private_key_type)?;
    let mut matching: Vec<&RecipientInfo> = recipients
        .iter()
        .filter(|recipient| recipient.key_type == expected_type)
        .collect();
    if matching.is_empty() {
        let available = recipients
            .iter()
            .map(|recipient| recipient.key_type.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(Error::Key(format!(
            "no recipient entry matches the provided {} private key (recipients in file: {})",
            private_key_type.as_str(),
            available
        )));
    }

    if expected_type == RecipientKeyType::X25519 {
        if private_key.len() != 32 {
            return Err(Error::Key(format!(
                "invalid x25519 private key length: expected 32 bytes, got {}",
                private_key.len()
            )));
        }
        use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
        let secret_bytes: [u8; 32] = private_key
            .try_into()
            .map_err(|_| Error::Key("invalid x25519 private key length".to_string()))?;
        let secret = X25519StaticSecret::from(secret_bytes);
        let public = X25519PublicKey::from(&secret);
        let fingerprint = blake3_fingerprint(public.as_bytes());
        matching.retain(|recipient| recipient.public_key_fingerprint == fingerprint);
        if matching.is_empty() {
            return Err(Error::Key(
                "the provided X25519 private key does not match any recipient entry in this file"
                    .to_string(),
            ));
        }
    }

    let mut last_error = None;
    for recipient in matching {
        match unwrap_recipient_cek(recipient, private_key_type, private_key) {
            Ok(cek) => return Ok(cek),
            Err(error) => last_error = Some(error),
        }
    }
    Err(Error::Key(format!(
        "unable to unwrap the content key with the provided {} private key: {}",
        private_key_type.as_str(),
        last_error
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no matching recipient".to_string())
    )))
}

pub fn encrypt_file_for_recipients(
    input_path: &str,
    output_path: &str,
    recipients: &[RecipientPublicKey],
    symmetric_algo: &str,
    compression_algo: &str,
    compress_level: u32,
    integrity_algo: &str,
    preserve_mode: bool,
    preserve_timestamps: bool,
    progress: bool,
) -> Result<()> {
    if recipients.is_empty() {
        return Err(Error::InvalidParams(
            "at least one recipient public key is required".to_string(),
        ));
    }
    if !matches!(symmetric_algo, "aes-256-gcm" | "chacha20") {
        return Err(Error::UnsupportedAlgorithm(symmetric_algo.to_string()));
    }

    let input_file = File::open(input_path)?;
    let metadata = input_file.metadata()?;
    let original_size = metadata.len();

    let mut input_reader = BufReader::new(input_file);
    let mut original_data = Vec::new();
    input_reader.read_to_end(&mut original_data)?;

    let mut cek = [0u8; 32];
    OsRng.fill_bytes(&mut cek);
    let mut recipient_infos = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        if progress {
            eprintln!(
                "Wrapping content key for {} recipient ({})...",
                recipient.key_type.as_str(),
                blake3_fingerprint(&recipient.public_key)
            );
        }
        recipient_infos.push(wrap_recipient_cek(recipient, &cek)?);
    }

    let all_kyber = recipients
        .iter()
        .all(|recipient| recipient.key_type == KeyType::Kyber768);
    let encryption_mode = if all_kyber {
        EncryptionMode::KyberHybrid
    } else {
        EncryptionMode::AsymmetricRecipients
    };

    let mut header = FileHeader::new();
    header.encryption_mode = encryption_mode;
    header.auth_type = AuthType::Asymmetric;
    header.algorithm = symmetric_algo.to_string();
    header.original_size = original_size;
    if let Some(name) = Path::new(input_path).file_name() {
        header.original_name = Some(name.to_string_lossy().to_string());
    }
    if preserve_mode {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            header.original_mode = Some(metadata.mode());
        }
    }
    if preserve_timestamps {
        if let Ok(modified) = metadata.modified() {
            header.original_modified = Some(modified.into());
        }
    }

    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    header.iv = iv;
    header.recipients = Some(recipient_infos);

    let data_to_encrypt = if compression_algo != "none" {
        if progress {
            eprintln!("Compressing with {}...", compression_algo);
        }
        let compressed =
            compression::compress_data(&original_data, compression_algo, compress_level as i32)?;
        header.compression = Some(CompressionInfo {
            algorithm: compression_algo.to_string(),
            level: compress_level,
            original_size,
            compressed_size: compressed.len() as u64,
        });
        compressed
    } else {
        original_data
    };

    if integrity_algo != "none" {
        let hash = hashing::hash_data(&data_to_encrypt, integrity_algo, &[], None)?;
        header.original_hash = Some((hash_algo_from_str(integrity_algo)?, hash));
    }

    if progress {
        eprintln!("Encrypting with {}...", symmetric_algo);
    }
    let ciphertext = match symmetric_algo {
        "aes-256-gcm" => encrypt_aes_gcm(&data_to_encrypt, &cek, &iv)?,
        "chacha20" => encrypt_chacha20(&data_to_encrypt, &cek, &iv)?,
        _ => unreachable!("symmetric algorithm validated above"),
    };

    let mut final_file = File::create(output_path)?;
    header.write_to_file(&mut final_file)?;
    final_file.write_all(&ciphertext)?;
    final_file.flush()?;

    if progress {
        eprintln!(
            "Recipient encryption completed ({} -> {} bytes, {} recipient(s))",
            original_size,
            ciphertext.len(),
            recipients.len()
        );
    }

    Ok(())
}

pub fn decrypt_file_with_private_key(
    input_path: &str,
    output_path: &str,
    private_key_type: KeyType,
    private_key: &[u8],
    no_decompress: bool,
    verify_integrity: bool,
    restore_mode: bool,
    restore_timestamps: bool,
    progress: bool,
) -> Result<()> {
    let (header, mut input_file) = FileHeader::read_from_file(input_path)?;

    if !matches!(
        header.encryption_mode,
        EncryptionMode::AsymmetricRecipients | EncryptionMode::KyberHybrid
    ) {
        return Err(Error::InvalidFormat(format!(
            "file is not encrypted for recipients (mode: {})",
            header.encryption_mode.as_str()
        )));
    }

    if progress {
        eprintln!(
            "File: {}, Algorithm: {}, Original size: {}, Header size: {}",
            header.original_name.as_deref().unwrap_or("unknown"),
            header.algorithm,
            header.original_size,
            header.header_size
        );
    }

    let cek = unwrap_content_key(&header, private_key_type, private_key)?;

    let mut ciphertext = Vec::new();
    input_file.read_to_end(&mut ciphertext)?;

    if progress {
        eprintln!("Decrypting...");
    }
    let decrypted_data = match header.algorithm.as_str() {
        "aes-256-gcm" => decrypt_aes_gcm(&ciphertext, &cek, &header.iv)?,
        "chacha20" => decrypt_chacha20(&ciphertext, &cek, &header.iv)?,
        algo => return Err(Error::UnsupportedAlgorithm(algo.to_string())),
    };

    if verify_integrity {
        if let Some((hash_algo, expected_hash)) = &header.original_hash {
            if progress {
                eprintln!("Verifying integrity...");
            }
            let actual_hash =
                hashing::hash_data(&decrypted_data, hash_algo_to_str(hash_algo)?, &[], None)?;
            if actual_hash != *expected_hash {
                return Err(Error::IntegrityCheckFailed);
            }
            if progress {
                eprintln!("Integrity verified");
            }
        }
    }

    let final_data = if let Some(comp) = &header.compression {
        if no_decompress {
            if progress {
                eprintln!("Skipping decompression (--no-decompress)");
            }
            decrypted_data
        } else {
            if progress {
                eprintln!("Decompressing with {}...", comp.algorithm);
            }
            compression::decompress_data(&decrypted_data, &comp.algorithm)?
        }
    } else {
        decrypted_data
    };

    if let Some(parent) = Path::new(output_path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output_path, &final_data)?;

    if restore_mode {
        if let Some(mode) = header.original_mode {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perm = std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions(output_path, perm)?;
            }
        }
    }
    if restore_timestamps {
        if let Some(modified) = header.original_modified {
            let filetime = filetime::FileTime::from_system_time(modified.into());
            filetime::set_file_times(output_path, filetime, filetime)?;
        }
    }

    if progress {
        eprintln!("Decryption completed!");
    }

    Ok(())
}

// Backward-compatible wrappers for single-recipient Kyber operations.
pub fn encrypt_file_hybrid(
    input_path: &str,
    output_path: &str,
    recipient_public_key: &[u8],
    symmetric_algo: &str,
    compression_algo: &str,
    compress_level: u32,
    integrity_algo: &str,
    preserve_mode: bool,
    preserve_timestamps: bool,
    progress: bool,
) -> Result<()> {
    let recipient = RecipientPublicKey {
        key_type: KeyType::Kyber768,
        public_key: recipient_public_key.to_vec(),
    };
    encrypt_file_for_recipients(
        input_path,
        output_path,
        &[recipient],
        symmetric_algo,
        compression_algo,
        compress_level,
        integrity_algo,
        preserve_mode,
        preserve_timestamps,
        progress,
    )
}

pub fn decrypt_file_hybrid(
    input_path: &str,
    output_path: &str,
    recipient_secret_key: &[u8],
    no_decompress: bool,
    verify_integrity: bool,
    restore_mode: bool,
    restore_timestamps: bool,
    progress: bool,
) -> Result<()> {
    decrypt_file_with_private_key(
        input_path,
        output_path,
        KeyType::Kyber768,
        recipient_secret_key,
        no_decompress,
        verify_integrity,
        restore_mode,
        restore_timestamps,
        progress,
    )
}

pub fn read_key_file(path: &str, password: Option<&str>) -> Result<Vec<u8>> {
    crate::key::load_key_material(path, password)
}

pub fn verify_integrity(input_path: &str, key: &[u8]) -> Result<()> {
    let (header, mut file) = FileHeader::read_from_file(input_path)?;
    let (hash_algo, expected_hash) = header
        .original_hash
        .as_ref()
        .ok_or(Error::MissingIntegrityHash)?;

    let mut ciphertext = Vec::new();
    file.read_to_end(&mut ciphertext)?;

    let key = derive_decryption_key(&header, key)?;

    let decrypted = match header.algorithm.as_str() {
        "aes-256-gcm" => decrypt_aes_gcm(&ciphertext, &key, &header.iv)?,
        "chacha20" => decrypt_chacha20(&ciphertext, &key, &header.iv)?,
        algo if algo.starts_with("hybrid-") => {
            return Err(Error::InvalidFormat(
                "Use --private-key with a Kyber private key to verify hybrid files".to_string(),
            ));
        }
        algo => return Err(Error::UnsupportedAlgorithm(algo.to_string())),
    };

    let actual_hash = hashing::hash_data(&decrypted, hash_algo_to_str(hash_algo)?, &[], None)?;
    if actual_hash != *expected_hash {
        return Err(Error::IntegrityCheckFailed);
    }
    Ok(())
}

pub fn verify_integrity_with_private_key(
    input_path: &str,
    private_key_type: KeyType,
    private_key: &[u8],
) -> Result<()> {
    let (header, mut file) = FileHeader::read_from_file(input_path)?;
    if !matches!(
        header.encryption_mode,
        EncryptionMode::AsymmetricRecipients | EncryptionMode::KyberHybrid
    ) {
        return Err(Error::InvalidFormat(format!(
            "file is not encrypted for recipients (mode: {})",
            header.encryption_mode.as_str()
        )));
    }
    let (hash_algo, expected_hash) = header
        .original_hash
        .as_ref()
        .ok_or(Error::MissingIntegrityHash)?;
    let cek = unwrap_content_key(&header, private_key_type, private_key)?;

    let mut ciphertext = Vec::new();
    file.read_to_end(&mut ciphertext)?;
    let decrypted = match header.algorithm.as_str() {
        "aes-256-gcm" => decrypt_aes_gcm(&ciphertext, &cek, &header.iv)?,
        "chacha20" => decrypt_chacha20(&ciphertext, &cek, &header.iv)?,
        algo => return Err(Error::UnsupportedAlgorithm(algo.to_string())),
    };

    let actual_hash = hashing::hash_data(&decrypted, hash_algo_to_str(hash_algo)?, &[], None)?;
    if actual_hash != *expected_hash {
        return Err(Error::IntegrityCheckFailed);
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct BenchmarkResult {
    pub algorithm: String,
    pub label: String,
    pub duration: Duration,
    pub data_size: usize,
    pub bytes_processed: Option<usize>,
}

impl BenchmarkResult {
    pub fn throughput_bytes_per_sec(&self) -> Option<f64> {
        let bytes = self.bytes_processed?;
        let seconds = self.duration.as_secs_f64();
        if seconds > 0.0 {
            Some(bytes as f64 / seconds)
        } else {
            None
        }
    }

    pub fn throughput_mb_per_sec(&self) -> Option<f64> {
        self.throughput_bytes_per_sec()
            .map(|bytes| bytes / (1024.0 * 1024.0))
    }
}

pub fn run_benchmark(algos: &[&str], data_size: usize) -> Result<Vec<BenchmarkResult>> {
    let data = vec![0u8; data_size];
    let key = vec![0u8; 32];
    let iv = [0u8; 12];
    let mut results = Vec::with_capacity(algos.len());

    for algo in algos {
        let (label, bytes_processed, duration) = match *algo {
            "aes-256-gcm" => {
                let start = Instant::now();
                let _ = encrypt_aes_gcm(&data, &key, &iv)?;
                ("AES-256-GCM", Some(data_size), start.elapsed())
            }
            "chacha20" => {
                let start = Instant::now();
                let _ = encrypt_chacha20(&data, &key, &iv)?;
                ("ChaCha20", Some(data_size), start.elapsed())
            }
            "blake3" => {
                let start = Instant::now();
                let _ = hashing::hash_data(&data, "blake3", &[], None)?;
                ("BLAKE3", Some(data_size), start.elapsed())
            }
            "sha256" => {
                let start = Instant::now();
                let _ = hashing::hash_data(&data, "sha256", &[], None)?;
                ("SHA-256", Some(data_size), start.elapsed())
            }
            "sha3-256" => {
                let start = Instant::now();
                let _ = hashing::hash_data(&data, "sha3-256", &[], None)?;
                ("SHA3-256", Some(data_size), start.elapsed())
            }
            "sha3-512" => {
                let start = Instant::now();
                let _ = hashing::hash_data(&data, "sha3-512", &[], None)?;
                ("SHA3-512", Some(data_size), start.elapsed())
            }
            "xxh3" => {
                let start = Instant::now();
                let _ = hashing::hash_data(&data, "xxh3", &[], None)?;
                ("xxHash3", Some(data_size), start.elapsed())
            }
            "kyber-768" => {
                use crate::pqc;
                let start = Instant::now();
                let keypair = pqc::generate_keypair()?;
                let (_, _) = pqc::encapsulate(&keypair.public_key)?;
                ("Kyber-768 (keygen + encapsulate)", None, start.elapsed())
            }
            other => return Err(Error::UnsupportedAlgorithm(other.to_string())),
        };
        results.push(BenchmarkResult {
            algorithm: (*algo).to_string(),
            label: label.to_string(),
            duration,
            data_size,
            bytes_processed,
        });
    }

    Ok(results)
}

fn encrypt_aes_gcm(data: &[u8], key: &[u8], iv: &[u8; 12]) -> Result<Vec<u8>> {
    let key = Key::<Aes256Gcm>::from_slice(key);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(iv);
    
    cipher.encrypt(nonce, data)
        .map_err(|e| Error::Crypto(format!("Encryption failed: {}", e)))
}

fn decrypt_aes_gcm(data: &[u8], key: &[u8], iv: &[u8; 12]) -> Result<Vec<u8>> {
    let key = Key::<Aes256Gcm>::from_slice(key);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(iv);
    
    cipher.decrypt(nonce, data)
        .map_err(|e| Error::Crypto(format!("Decryption failed: {}", e)))
}

fn encrypt_chacha20(data: &[u8], key: &[u8], iv: &[u8; 12]) -> Result<Vec<u8>> {
    use chacha20poly1305::Key as ChaKey;
    
    let key = ChaKey::from_slice(key);
    let cipher = ChaCha20Poly1305::new(key);
    let nonce = chacha20poly1305::Nonce::from_slice(iv);
    
    cipher.encrypt(nonce, data)
        .map_err(|e| Error::Crypto(format!("Encryption failed: {}", e)))
}

fn decrypt_chacha20(data: &[u8], key: &[u8], iv: &[u8; 12]) -> Result<Vec<u8>> {
    use chacha20poly1305::Key as ChaKey;
    
    let key = ChaKey::from_slice(key);
    let cipher = ChaCha20Poly1305::new(key);
    let nonce = chacha20poly1305::Nonce::from_slice(iv);
    
    cipher.decrypt(nonce, data)
        .map_err(|e| Error::Crypto(format!("Decryption failed: {}", e)))
}

fn derive_decryption_key(header: &FileHeader, key_material: &[u8]) -> Result<Vec<u8>> {
    match header.encryption_mode {
        EncryptionMode::SymmetricPassword => {
            let salt = header.salt.as_ref().ok_or_else(|| {
                Error::InvalidFormat(
                    "password-encrypted file is missing the salt in its header".to_string(),
                )
            })?;
            let kdf_params = header.key_derivation.as_ref().ok_or_else(|| {
                Error::InvalidFormat(
                    "password-encrypted file is missing KDF parameters in its header".to_string(),
                )
            })?;
            kdf::derive_key(key_material, salt, kdf_params)
        }
        EncryptionMode::SymmetricKey => {
            if key_material.len() != 32 {
                return Err(Error::Key(format!(
                    "symmetric key-file decryption requires a 32-byte key (got {} bytes); use an aes-256 or chacha20 key",
                    key_material.len()
                )));
            }
            Ok(key_material.to_vec())
        }
        EncryptionMode::KyberHybrid => Err(Error::InvalidFormat(
            "Use --kyber-hybrid with private key to verify or decrypt hybrid files".to_string(),
        )),
        EncryptionMode::AsymmetricRecipients => Err(Error::InvalidFormat(
            "asymmetric-encrypted files require a matching private key".to_string(),
        )),
    }
}

fn hash_algo_from_str(s: &str) -> Result<HashAlgo> {
    match s {
        "blake3" => Ok(HashAlgo::Blake3),
        "sha256" => Ok(HashAlgo::Sha256),
        "sha3-256" => Ok(HashAlgo::Sha3_256),
        "sha3-512" => Ok(HashAlgo::Sha3_512),
        "xxh3" => Ok(HashAlgo::Xxh3),
        _ => Err(Error::UnsupportedAlgorithm(s.to_string())),
    }
}

fn hash_algo_to_str(algo: &HashAlgo) -> Result<&'static str> {
    match algo {
        HashAlgo::Blake3 => Ok("blake3"),
        HashAlgo::Sha256 => Ok("sha256"),
        HashAlgo::Sha3_256 => Ok("sha3-256"),
        HashAlgo::Sha3_512 => Ok("sha3-512"),
        HashAlgo::Xxh3 => Ok("xxh3"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempPath(PathBuf);

    impl TempPath {
        fn new(name: &str) -> Self {
            let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = std::env::temp_dir().join(format!(
                "tems-crypt-test-{}-{}-{}",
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

    impl Drop for TempPath {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn setup_plain(name: &str, data: &[u8]) -> TempPath {
        let path = TempPath::new(name);
        fs::write(&path.0, data).unwrap();
        path
    }

    fn encrypt_test(
        input: &str,
        output: &str,
        key: &[u8],
        auth: AuthType,
        symmetric: &str,
        kdf_algo: &str,
        kdf_params: Option<&str>,
    ) -> Result<()> {
        encrypt_file(
            input,
            output,
            key,
            auth,
            symmetric,
            None,
            None,
            "none",
            6,
            kdf_algo,
            kdf_params,
            "blake3",
            false,
            false,
            false,
        )
    }

    fn decrypt_test(input: &str, output: &str, key: &[u8]) -> Result<()> {
        decrypt_file(input, output, key, false, true, false, false, false)
    }

    #[test]
    fn password_pbkdf2_uses_stored_header_parameters() {
        let plain = setup_plain("pbkdf2-plain", b"pbkdf2 test payload");
        let encrypted = TempPath::new("pbkdf2-enc");
        let output = TempPath::new("pbkdf2-out");
        let password = b"correct horse battery staple";

        encrypt_test(
            plain.str(),
            encrypted.str(),
            password,
            AuthType::Password,
            "aes-256-gcm",
            "pbkdf2",
            Some("iterations=1000"),
        )
        .unwrap();

        let (header, _) = FileHeader::read_from_file(&encrypted.0).unwrap();
        assert_eq!(header.encryption_mode, EncryptionMode::SymmetricPassword);
        assert!(header.salt.is_some());
        let kdf = header.key_derivation.as_ref().unwrap();
        assert_eq!(kdf.algorithm, "pbkdf2");
        assert_eq!(kdf.iterations, 1000);

        decrypt_test(encrypted.str(), output.str(), password).unwrap();
        assert_eq!(
            fs::read(&output.0).unwrap(),
            b"pbkdf2 test payload"
        );
        verify_integrity(encrypted.str(), password).unwrap();
        assert!(decrypt_test(encrypted.str(), output.str(), b"wrong").is_err());
    }

    #[test]
    fn password_argon2_applies_custom_memory_time_and_parallelism() {
        let plain = setup_plain("argon2-plain", b"argon2 custom params");
        let encrypted = TempPath::new("argon2-enc");
        let output = TempPath::new("argon2-out");
        let password = b"secret-password";

        encrypt_test(
            plain.str(),
            encrypted.str(),
            password,
            AuthType::Password,
            "chacha20",
            "argon2",
            Some("m=1024,t=1,p=1"),
        )
        .unwrap();

        let (header, _) = FileHeader::read_from_file(&encrypted.0).unwrap();
        let kdf = header.key_derivation.as_ref().unwrap();
        assert_eq!(kdf.algorithm, "argon2");
        assert_eq!(kdf.memory, 1024);
        assert_eq!(kdf.iterations, 1);
        assert_eq!(kdf.parallelism, 1);

        decrypt_test(encrypted.str(), output.str(), password).unwrap();
        assert_eq!(fs::read(&output.0).unwrap(), b"argon2 custom params");
    }

    fn generate_test_key_pair(
        key_type: &str,
        private_path: &TempPath,
        public_path: &TempPath,
    ) {
        crate::key::generate_key(
            key_type,
            private_path.str(),
            Some(public_path.str()),
            "raw",
            None,
            None,
            true,
            None,
        )
        .unwrap();
    }

    #[test]
    fn multi_recipient_x25519_and_kyber_round_trip() {
        let x_priv = TempPath::new("x25519-priv");
        let x_pub = TempPath::new("x25519-pub");
        let k_priv = TempPath::new("kyber-priv");
        let k_pub = TempPath::new("kyber-pub");
        generate_test_key_pair("x25519", &x_priv, &x_pub);
        generate_test_key_pair("kyber-768", &k_priv, &k_pub);

        let (x_pub_type, x_pub_bytes) = crate::key::load_public_key_material(x_pub.str()).unwrap();
        let (k_pub_type, k_pub_bytes) = crate::key::load_public_key_material(k_pub.str()).unwrap();
        let recipients = vec![
            RecipientPublicKey {
                key_type: x_pub_type,
                public_key: x_pub_bytes,
            },
            RecipientPublicKey {
                key_type: k_pub_type,
                public_key: k_pub_bytes,
            },
        ];

        let plain = setup_plain("recipients-plain", b"multi recipient payload");
        let encrypted = TempPath::new("recipients-enc");
        let output_x = TempPath::new("recipients-out-x");
        let output_k = TempPath::new("recipients-out-k");

        encrypt_file_for_recipients(
            plain.str(),
            encrypted.str(),
            &recipients,
            "chacha20",
            "zstd",
            2,
            "blake3",
            false,
            false,
            false,
        )
        .unwrap();

        let (header, _) = FileHeader::read_from_file(&encrypted.0).unwrap();
        assert_eq!(header.encryption_mode, EncryptionMode::AsymmetricRecipients);
        let entries = header.recipients.as_ref().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].key_type, RecipientKeyType::X25519);
        assert!(entries[0].ephemeral_public_key.is_some());
        assert_eq!(entries[1].key_type, RecipientKeyType::Kyber768);
        assert!(entries[1].kem_ciphertext.is_some());

        let (x_type, x_secret) = crate::key::load_secret_key_material(x_priv.str(), None).unwrap();
        decrypt_file_with_private_key(
            encrypted.str(),
            output_x.str(),
            x_type,
            &x_secret,
            false,
            true,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(fs::read(&output_x.0).unwrap(), b"multi recipient payload");

        let (k_type, k_secret) = crate::key::load_secret_key_material(k_priv.str(), None).unwrap();
        decrypt_file_with_private_key(
            encrypted.str(),
            output_k.str(),
            k_type,
            &k_secret,
            false,
            true,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(fs::read(&output_k.0).unwrap(), b"multi recipient payload");
    }

    #[test]
    fn kyber_only_recipient_uses_kyber_hybrid_mode() {
        let k_priv = TempPath::new("kyber-only-priv");
        let k_pub = TempPath::new("kyber-only-pub");
        generate_test_key_pair("kyber-768", &k_priv, &k_pub);
        let (_, k_pub_bytes) = crate::key::load_public_key_material(k_pub.str()).unwrap();
        let recipient = RecipientPublicKey {
            key_type: KeyType::Kyber768,
            public_key: k_pub_bytes,
        };

        let plain = setup_plain("kyber-only-plain", b"kyber only payload");
        let encrypted = TempPath::new("kyber-only-enc");
        let output = TempPath::new("kyber-only-out");
        encrypt_file_for_recipients(
            plain.str(),
            encrypted.str(),
            &[recipient],
            "aes-256-gcm",
            "none",
            6,
            "blake3",
            false,
            false,
            false,
        )
        .unwrap();
        let (header, _) = FileHeader::read_from_file(&encrypted.0).unwrap();
        assert_eq!(header.encryption_mode, EncryptionMode::KyberHybrid);

        let (k_type, k_secret) = crate::key::load_secret_key_material(k_priv.str(), None).unwrap();
        decrypt_file_with_private_key(
            encrypted.str(),
            output.str(),
            k_type,
            &k_secret,
            false,
            true,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(fs::read(&output.0).unwrap(), b"kyber only payload");
    }

    #[test]
    fn rsa_oaep_recipient_round_trip() {
        use rand::rngs::OsRng;
        use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
        use rsa::{RsaPrivateKey, RsaPublicKey};

        let mut rng = OsRng;
        // 1024-bit key keeps the unit test fast while exercising RSA-OAEP code paths.
        let private_key = RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let public_key = RsaPublicKey::from(&private_key);
        let private_der = private_key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let public_der = public_key.to_public_key_der().unwrap().as_bytes().to_vec();

        let recipient = RecipientPublicKey {
            key_type: KeyType::Rsa2048,
            public_key: public_der,
        };
        let plain = setup_plain("rsa-plain", b"rsa oaep payload");
        let encrypted = TempPath::new("rsa-enc");
        let output = TempPath::new("rsa-out");
        encrypt_file_for_recipients(
            plain.str(),
            encrypted.str(),
            &[recipient],
            "aes-256-gcm",
            "none",
            6,
            "blake3",
            false,
            false,
            false,
        )
        .unwrap();
        let (header, _) = FileHeader::read_from_file(&encrypted.0).unwrap();
        assert_eq!(header.encryption_mode, EncryptionMode::AsymmetricRecipients);
        let entry = &header.recipients.as_ref().unwrap()[0];
        assert_eq!(entry.key_type, RecipientKeyType::Rsa2048);
        assert!(!entry.encrypted_key.is_empty());

        decrypt_file_with_private_key(
            encrypted.str(),
            output.str(),
            KeyType::Rsa2048,
            &private_der,
            false,
            true,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(fs::read(&output.0).unwrap(), b"rsa oaep payload");
    }

    #[test]
    fn ed25519_is_rejected_as_encryption_recipient() {
        let e_priv = TempPath::new("ed25519-priv");
        let e_pub = TempPath::new("ed25519-pub");
        generate_test_key_pair("ed25519", &e_priv, &e_pub);
        let (e_type, e_pub_bytes) = crate::key::load_public_key_material(e_pub.str()).unwrap();
        assert_eq!(e_type, KeyType::Ed25519);
        let recipient = RecipientPublicKey {
            key_type: e_type,
            public_key: e_pub_bytes,
        };
        let plain = setup_plain("ed25519-plain", b"should fail");
        let encrypted = TempPath::new("ed25519-enc");
        let error = encrypt_file_for_recipients(
            plain.str(),
            encrypted.str(),
            &[recipient],
            "aes-256-gcm",
            "none",
            6,
            "blake3",
            false,
            false,
            false,
        )
        .unwrap_err();
        assert!(matches!(error, Error::InvalidParams(message) if message.contains("Ed25519")));
    }

    #[test]
    fn verify_integrity_reports_missing_stored_hash() {
        let plain = setup_plain("nohash-plain", b"no hash payload");
        let encrypted = TempPath::new("nohash-enc");
        let password = b"pw";
        encrypt_file(
            plain.str(),
            encrypted.str(),
            password,
            AuthType::Password,
            "aes-256-gcm",
            None,
            None,
            "none",
            6,
            "argon2",
            Some("m=1024,t=1,p=1"),
            "none",
            false,
            false,
            false,
        )
        .unwrap();
        let error = verify_integrity(encrypted.str(), password).unwrap_err();
        assert!(matches!(error, Error::MissingIntegrityHash));
    }

    #[test]
    fn verify_integrity_with_private_key_supports_recipient_files() {
        let x_priv = TempPath::new("verify-x-priv");
        let x_pub = TempPath::new("verify-x-pub");
        generate_test_key_pair("x25519", &x_priv, &x_pub);
        let (x_type, x_pub_bytes) = crate::key::load_public_key_material(x_pub.str()).unwrap();
        let (_, x_secret) = crate::key::load_secret_key_material(x_priv.str(), None).unwrap();
        let recipient = RecipientPublicKey {
            key_type: x_type,
            public_key: x_pub_bytes,
        };
        let plain = setup_plain("verify-recipient-plain", b"recipient integrity payload");
        let encrypted = TempPath::new("verify-recipient-enc");
        encrypt_file_for_recipients(
            plain.str(),
            encrypted.str(),
            &[recipient],
            "aes-256-gcm",
            "none",
            6,
            "blake3",
            false,
            false,
            false,
        )
        .unwrap();
        verify_integrity_with_private_key(encrypted.str(), KeyType::X25519, &x_secret).unwrap();

        let other_priv = TempPath::new("verify-other-priv");
        let other_pub = TempPath::new("verify-other-pub");
        generate_test_key_pair("x25519", &other_priv, &other_pub);
        let (_, other_secret) =
            crate::key::load_secret_key_material(other_priv.str(), None).unwrap();
        assert!(verify_integrity_with_private_key(
            encrypted.str(),
            KeyType::X25519,
            &other_secret
        )
        .is_err());
    }

    #[test]
    fn benchmark_returns_structured_results() {
        let results = run_benchmark(&["blake3", "kyber-768"], 1024).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].algorithm, "blake3");
        assert_eq!(results[0].bytes_processed, Some(1024));
        assert!(results[0].throughput_bytes_per_sec().is_some());
        assert_eq!(results[1].algorithm, "kyber-768");
        assert!(results[1].bytes_processed.is_none());
        assert!(run_benchmark(&["unknown-algo"], 1024).is_err());
    }

    #[test]
    fn key_file_mode_uses_direct_key_without_kdf_or_salt() {
        let plain = setup_plain("keymode-plain", b"key file direct mode");
        let encrypted = TempPath::new("keymode-enc");
        let output = TempPath::new("keymode-out");
        let key = [0xABu8; 32];

        encrypt_test(
            plain.str(),
            encrypted.str(),
            &key,
            AuthType::KeyFile,
            "chacha20",
            "argon2",
            Some("m=1024,t=1,p=1"), // Must be ignored in key-file mode.
        )
        .unwrap();

        let (header, _) = FileHeader::read_from_file(&encrypted.0).unwrap();
        assert_eq!(header.encryption_mode, EncryptionMode::SymmetricKey);
        assert!(header.key_derivation.is_none());
        assert!(header.salt.is_none());

        decrypt_test(encrypted.str(), output.str(), &key).unwrap();
        assert_eq!(fs::read(&output.0).unwrap(), b"key file direct mode");
        verify_integrity(encrypted.str(), &key).unwrap();

        let wrong_key = [0xCDu8; 32];
        assert!(decrypt_test(encrypted.str(), output.str(), &wrong_key).is_err());
        assert!(decrypt_test(encrypted.str(), output.str(), &[0u8; 16]).is_err());
        assert!(encrypt_test(
            plain.str(),
            TempPath::new("keymode-short").str(),
            &[0u8; 16],
            AuthType::KeyFile,
            "aes-256-gcm",
            "argon2",
            None,
        )
        .is_err());
    }
}

