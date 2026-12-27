use crate::error::{Error, Result};
use crate::keyfile::{KeyEncoding, KeyFile, KeyRole, KeyType};
use std::fs;

pub fn generate_key(
    key_type: &str,
    output_path: &str,
    public_path: Option<&str>,
    format: &str,
    seed: Option<&str>,
    password: Option<String>,
    no_encrypt: bool,
    permissions: Option<&str>,
) -> Result<()> {
    let key_type = KeyType::from_name(key_type)?;
    let encoding = KeyEncoding::from_name(format)?;
    if seed.is_some() && !key_type.is_symmetric() {
        return Err(Error::InvalidParams(
            "seed-based generation is only supported for symmetric keys".to_string(),
        ));
    }
    if public_path.is_some() && key_type.is_symmetric() {
        return Err(Error::InvalidParams(
            "symmetric keys do not have a public key file".to_string(),
        ));
    }

    let (secret, public_key, role) = generate_material(key_type, seed)?;
    let password = if no_encrypt { None } else { password.as_deref() };
    let container = KeyFile::create(key_type, role, public_key, Some(secret), password)?;
    fs::write(output_path, container.encode(encoding)?)?;

    if let Some(public_path) = public_path {
        let public_material = container.public_key.clone().ok_or_else(|| {
            Error::Key(format!(
                "key type {} does not produce public key material",
                key_type.as_str()
            ))
        })?;
        let public_container =
            KeyFile::create(key_type, KeyRole::Public, Some(public_material), None, None)?;
        fs::write(public_path, public_container.encode(encoding)?)?;
    }

    if let Some(perm) = permissions {
        set_permissions(output_path, perm)?;
    }

    if key_type == KeyType::Kyber768 {
        println!("Kyber-768 key pair generated:");
        println!("  Private key: {}", output_path);
        if let Some(pub_path) = public_path {
            println!("  Public key: {}", pub_path);
        }
    }

    Ok(())
}

fn generate_material(
    key_type: KeyType,
    seed: Option<&str>,
) -> Result<(Vec<u8>, Option<Vec<u8>>, KeyRole)> {
    match key_type {
        KeyType::Aes128 => {
            let key = generate_symmetric_key(16, seed)?;
            Ok((key, None, KeyRole::Symmetric))
        }
        KeyType::Aes256 | KeyType::Chacha20 => {
            let key = generate_symmetric_key(32, seed)?;
            Ok((key, None, KeyRole::Symmetric))
        }
        KeyType::X25519 => {
            use x25519_dalek::{PublicKey, StaticSecret};
            let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
            let public = PublicKey::from(&secret);
            Ok((
                secret.to_bytes().to_vec(),
                Some(public.as_bytes().to_vec()),
                KeyRole::Private,
            ))
        }
        KeyType::Ed25519 => {
            use ed25519_dalek::SigningKey;
            use rand::RngCore;
            let mut secret_bytes = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
            let signing_key = SigningKey::from_bytes(&secret_bytes);
            let public_bytes = signing_key.verifying_key().to_bytes().to_vec();
            Ok((
                signing_key.to_bytes().to_vec(),
                Some(public_bytes),
                KeyRole::Private,
            ))
        }
        KeyType::Rsa2048 => generate_rsa_material(2048),
        KeyType::Rsa3072 => generate_rsa_material(3072),
        KeyType::Rsa4096 => generate_rsa_material(4096),
        KeyType::EcdsaP256 | KeyType::EcdsaP384 => {
            use rcgen::{KeyPair, PublicKeyData, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};
            let alg = if key_type == KeyType::EcdsaP256 {
                &PKCS_ECDSA_P256_SHA256
            } else {
                &PKCS_ECDSA_P384_SHA384
            };
            let key_pair = KeyPair::generate_for(alg)
                .map_err(|e| Error::Key(format!("ECDSA key generation failed: {e}")))?;
            let secret = key_pair.serialize_der();
            let public = key_pair.subject_public_key_info();
            Ok((secret, Some(public), KeyRole::Private))
        }
        KeyType::Kyber768 => {
            let keypair = crate::pqc::generate_keypair()?;
            Ok((
                keypair.secret_key.to_vec(),
                Some(keypair.public_key.to_vec()),
                KeyRole::Private,
            ))
        }
    }
}

fn generate_symmetric_key(key_size: usize, seed: Option<&str>) -> Result<Vec<u8>> {
    if let Some(seed_phrase) = seed {
        derive_from_seed(seed_phrase.as_bytes(), key_size)
    } else {
        let mut key = vec![0u8; key_size];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut key);
        Ok(key)
    }
}

fn generate_rsa_material(bits: usize) -> Result<(Vec<u8>, Option<Vec<u8>>, KeyRole)> {
    use rand::rngs::OsRng;
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use rsa::{RsaPrivateKey, RsaPublicKey};

    let mut rng = OsRng;
    let private_key = RsaPrivateKey::new(&mut rng, bits)
        .map_err(|e| Error::Key(format!("RSA generation failed: {}", e)))?;
    let public_key = RsaPublicKey::from(&private_key);

    let private_bytes = private_key
        .to_pkcs8_der()
        .map_err(|e| Error::Key(format!("RSA encoding failed: {}", e)))?
        .as_bytes()
        .to_vec();
    let public_bytes = public_key
        .to_public_key_der()
        .map_err(|e| Error::Key(format!("RSA public encoding failed: {}", e)))?
        .as_bytes()
        .to_vec();

    Ok((private_bytes, Some(public_bytes), KeyRole::Private))
}

fn derive_from_seed(seed: &[u8], key_size: usize) -> Result<Vec<u8>> {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(seed);
    let hash = hasher.finalize();
    if key_size > hash.len() {
        return Err(Error::Key(format!(
            "requested symmetric key size {key_size} exceeds SHA3-256 output size"
        )));
    }
    Ok(hash[..key_size].to_vec())
}

fn set_permissions(path: &str, perm_str: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = u32::from_str_radix(perm_str, 8)
            .map_err(|_| Error::InvalidParams(format!("invalid octal permission mode: {perm_str}")))?;
        let perm = fs::Permissions::from_mode(mode);
        fs::set_permissions(path, perm)?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, perm_str);
    }
    Ok(())
}

pub fn load_keyfile(path: &str) -> Result<KeyFile> {
    let data = fs::read(path)
        .map_err(|e| Error::Key(format!("Unable to read key file '{path}': {e}")))?;
    let (key_file, _) = KeyFile::decode_any(&data)?;
    Ok(key_file)
}

pub fn load_secret_key_material(
    path: &str,
    password: Option<&str>,
) -> Result<(KeyType, Vec<u8>)> {
    let key_file = load_keyfile(path)?;
    if key_file.role == KeyRole::Public {
        return Err(Error::Key(format!(
            "key file '{path}' is a public key and cannot be used as secret key material"
        )));
    }
    let secret = key_file.unlock_secret(password)?;
    Ok((key_file.key_type, secret))
}

pub fn load_key_material(path: &str, password: Option<&str>) -> Result<Vec<u8>> {
    let (_, secret) = load_secret_key_material(path, password)?;
    Ok(secret)
}

pub fn load_public_key_material(path: &str) -> Result<(KeyType, Vec<u8>)> {
    let key_file = load_keyfile(path)?;
    let public = key_file.public_key.ok_or_else(|| {
        Error::Key(format!(
            "key file '{path}' does not contain public key material"
        ))
    })?;
    Ok((key_file.key_type, public))
}

pub fn format_key_info(path: &str, verbose: bool) -> Result<String> {
    let data = fs::read(path)
        .map_err(|e| Error::Key(format!("Unable to read key file '{path}': {e}")))?;
    let (key_file, encoding) = KeyFile::decode_any(&data)?;
    let mut out = String::new();

    out.push_str(&format!("Key file: {}\n", path));
    out.push_str(&format!("Size: {} bytes\n", data.len()));
    out.push_str(&format!("Encoding: {}\n", encoding.as_str()));
    out.push_str(&format!("Container: TKEY v{}\n", crate::keyfile::VERSION));
    out.push_str(&format!("Type: {}\n", key_file.key_type.as_str()));
    out.push_str(&format!("Role: {}\n", key_file.role.as_str()));

    if let Some(public) = &key_file.public_key {
        out.push_str(&format!("Public key: {} bytes\n", public.len()));
    }

    match &key_file.protection {
        Some(protection) => out.push_str(&format!("Protection: {}\n", protection.description())),
        None => out.push_str("Protection: none\n"),
    }

    match &key_file.secret {
        Some(secret) if key_file.is_protected() => {
            out.push_str(&format!("Secret payload: {} bytes (encrypted)\n", secret.len()))
        }
        Some(secret) => out.push_str(&format!("Secret payload: {} bytes\n", secret.len())),
        None => out.push_str("Secret payload: none\n"),
    }

    if let Some(public) = &key_file.public_key {
        out.push_str(&format!("Fingerprint (blake3): {}\n", blake3_hex(public)));
    } else if let Some(secret) = &key_file.secret {
        if !key_file.is_protected() {
            out.push_str(&format!("Fingerprint (blake3): {}\n", blake3_hex(secret)));
        } else if verbose {
            out.push_str(
                "Fingerprint: unavailable while the key is protected; use `key fingerprint --key-password ...`\n",
            );
        }
    }

    if verbose {
        out.push_str(&format!(
            "First container bytes: {:02x?}\n",
            &data[..data.len().min(16)]
        ));
    }

    Ok(out)
}

pub fn print_key_info(path: &str, verbose: bool) -> Result<()> {
    print!("{}", format_key_info(path, verbose)?);
    Ok(())
}

pub fn calculate_fingerprint(
    path: &str,
    algorithm: &str,
    password: Option<&str>,
) -> Result<String> {
    let key_file = load_keyfile(path)?;
    let material = if let Some(public) = &key_file.public_key {
        public.clone()
    } else {
        key_file.unlock_secret(password)?
    };

    match algorithm {
        "blake3" => Ok(blake3_hex(&material)),
        "sha256" => {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(&material);
            Ok(hex::encode(hasher.finalize()))
        }
        other => Err(Error::UnsupportedAlgorithm(other.to_string())),
    }
}

fn blake3_hex(data: &[u8]) -> String {
    let hash = blake3::hash(data);
    hex::encode(hash.as_bytes())
}

pub fn convert_key(input: &str, output: &str, from: &str, to: &str) -> Result<()> {
    let data = fs::read(input)
        .map_err(|e| Error::Key(format!("Unable to read key file '{input}': {e}")))?;
    let from_encoding = KeyEncoding::from_name(from)?;
    let to_encoding = KeyEncoding::from_name(to)?;
    let container = from_encoding.decode(&data)?;
    // Validate the container integrity and structure before writing anything.
    KeyFile::from_bytes(&container)?;
    fs::write(output, to_encoding.encode(&container))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_key_file() -> KeyFile {
        KeyFile::create(
            KeyType::Aes256,
            KeyRole::Symmetric,
            None,
            Some(vec![0x42; 32]),
            None,
        )
        .unwrap()
    }

    #[test]
    fn container_round_trip_all_encodings() {
        let key = make_key_file();
        for encoding in [
            KeyEncoding::Raw,
            KeyEncoding::Hex,
            KeyEncoding::Base64,
            KeyEncoding::Pem,
        ] {
            let encoded = key.encode(encoding).unwrap();
            let decoded = KeyFile::decode(encoding, &encoded).unwrap();
            assert_eq!(decoded.key_type, KeyType::Aes256);
            assert_eq!(decoded.role, KeyRole::Symmetric);
            assert_eq!(decoded.secret.as_deref(), Some(&[0x42u8; 32][..]));
            let (auto, detected) = KeyFile::decode_any(&encoded).unwrap();
            assert_eq!(detected, encoding);
            assert_eq!(auto.secret.as_deref(), Some(&[0x42u8; 32][..]));
        }
    }

    #[test]
    fn protects_and_unlocks_secret_with_argon2id_aead() {
        let protected = KeyFile::create(
            KeyType::Aes256,
            KeyRole::Symmetric,
            None,
            Some(vec![0x11; 32]),
            Some("correct horse battery staple"),
        )
        .unwrap();
        assert!(protected.is_protected());
        assert_ne!(protected.secret.as_deref(), Some(&[0x11u8; 32][..]));

        let bytes = protected.to_bytes().unwrap();
        let decoded = KeyFile::from_bytes(&bytes).unwrap();
        let secret = decoded
            .unlock_secret(Some("correct horse battery staple"))
            .unwrap();
        assert_eq!(secret, vec![0x11u8; 32]);

        let error = decoded.unlock_secret(Some("wrong password")).unwrap_err();
        assert!(matches!(error, Error::Key(message) if message.contains("incorrect password")));

        let error = decoded.unlock_secret(None).unwrap_err();
        assert!(matches!(error, Error::Key(_)));
    }

    #[test]
    fn rejects_tampered_container() {
        let mut bytes = make_key_file().to_bytes().unwrap();
        let last_secret_byte = bytes.len() - 33;
        bytes[last_secret_byte] ^= 0x01;
        let error = KeyFile::from_bytes(&bytes).unwrap_err();
        assert!(matches!(error, Error::Key(message) if message.contains("integrity")));
    }

    #[test]
    fn rejects_wrong_role_and_invalid_lengths() {
        let error = KeyFile::create(
            KeyType::Aes256,
            KeyRole::Symmetric,
            None,
            Some(vec![0x01; 31]),
            None,
        )
        .unwrap_err();
        assert!(matches!(error, Error::Key(_)));

        let error = KeyFile::create(
            KeyType::X25519,
            KeyRole::Public,
            None,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(error, Error::Key(_)));
    }
}
