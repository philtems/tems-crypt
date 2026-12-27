use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand::RngCore;
use zeroize::Zeroize;

use crate::error::{Error, Result};

pub const MAGIC: [u8; 8] = *b"TKEY0001";
pub const VERSION: u8 = 1;
const CHECKSUM_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

pub const DEFAULT_ARGON2_MEMORY: u32 = 19_456;
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 2;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 1;

const KDF_ARGON2ID: u8 = 0;
const AEAD_AES_256_GCM: u8 = 0;
const AAD_DOMAIN: &[u8] = b"tems-crypt-key-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    Aes128,
    Aes256,
    Chacha20,
    X25519,
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
    EcdsaP384,
    Kyber768,
}

impl KeyType {
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "aes-128" => Ok(KeyType::Aes128),
            "aes-256" => Ok(KeyType::Aes256),
            "chacha20" => Ok(KeyType::Chacha20),
            "x25519" => Ok(KeyType::X25519),
            "ed25519" => Ok(KeyType::Ed25519),
            "rsa-2048" => Ok(KeyType::Rsa2048),
            "rsa-3072" => Ok(KeyType::Rsa3072),
            "rsa-4096" => Ok(KeyType::Rsa4096),
            "ecdsa-p256" => Ok(KeyType::EcdsaP256),
            "ecdsa-p384" => Ok(KeyType::EcdsaP384),
            "kyber-768" => Ok(KeyType::Kyber768),
            other => Err(Error::UnsupportedAlgorithm(other.to_string())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            KeyType::Aes128 => "aes-128",
            KeyType::Aes256 => "aes-256",
            KeyType::Chacha20 => "chacha20",
            KeyType::X25519 => "x25519",
            KeyType::Ed25519 => "ed25519",
            KeyType::Rsa2048 => "rsa-2048",
            KeyType::Rsa3072 => "rsa-3072",
            KeyType::Rsa4096 => "rsa-4096",
            KeyType::EcdsaP256 => "ecdsa-p256",
            KeyType::EcdsaP384 => "ecdsa-p384",
            KeyType::Kyber768 => "kyber-768",
        }
    }

    pub fn is_symmetric(self) -> bool {
        matches!(
            self,
            KeyType::Aes128 | KeyType::Aes256 | KeyType::Chacha20
        )
    }

    fn to_byte(self) -> u8 {
        match self {
            KeyType::Aes128 => 0,
            KeyType::Aes256 => 1,
            KeyType::Chacha20 => 2,
            KeyType::X25519 => 3,
            KeyType::Ed25519 => 4,
            KeyType::Rsa2048 => 5,
            KeyType::Rsa4096 => 6,
            KeyType::Kyber768 => 7,
            KeyType::Rsa3072 => 8,
            KeyType::EcdsaP256 => 9,
            KeyType::EcdsaP384 => 10,
        }
    }

    fn from_byte(value: u8) -> Result<Self> {
        match value {
            0 => Ok(KeyType::Aes128),
            1 => Ok(KeyType::Aes256),
            2 => Ok(KeyType::Chacha20),
            3 => Ok(KeyType::X25519),
            4 => Ok(KeyType::Ed25519),
            5 => Ok(KeyType::Rsa2048),
            6 => Ok(KeyType::Rsa4096),
            7 => Ok(KeyType::Kyber768),
            8 => Ok(KeyType::Rsa3072),
            9 => Ok(KeyType::EcdsaP256),
            10 => Ok(KeyType::EcdsaP384),
            other => Err(Error::Key(format!(
                "invalid key container: unknown key type identifier {other}"
            ))),
        }
    }

    pub fn expected_secret_len(self) -> Option<usize> {
        match self {
            KeyType::Aes128 => Some(16),
            KeyType::Aes256 | KeyType::Chacha20 => Some(32),
            KeyType::X25519 | KeyType::Ed25519 => Some(32),
            KeyType::Kyber768 => Some(crate::pqc::SECRET_KEY_BYTES),
            KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => None,
            KeyType::EcdsaP256 | KeyType::EcdsaP384 => None,
        }
    }

    pub fn expected_public_len(self) -> Option<usize> {
        match self {
            KeyType::X25519 | KeyType::Ed25519 => Some(32),
            KeyType::Kyber768 => Some(crate::pqc::PUBLIC_KEY_BYTES),
            KeyType::Aes128 | KeyType::Aes256 | KeyType::Chacha20 => Some(0),
            KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => None,
            KeyType::EcdsaP256 | KeyType::EcdsaP384 => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    Symmetric,
    Private,
    Public,
}

impl KeyRole {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyRole::Symmetric => "symmetric",
            KeyRole::Private => "private",
            KeyRole::Public => "public",
        }
    }

    fn to_byte(self) -> u8 {
        match self {
            KeyRole::Symmetric => 0,
            KeyRole::Private => 1,
            KeyRole::Public => 2,
        }
    }

    fn from_byte(value: u8) -> Result<Self> {
        match value {
            0 => Ok(KeyRole::Symmetric),
            1 => Ok(KeyRole::Private),
            2 => Ok(KeyRole::Public),
            other => Err(Error::Key(format!(
                "invalid key container: unknown key role identifier {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct KeyProtection {
    pub alg_id: u8,
    pub aead_id: u8,
    pub memory: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

impl KeyProtection {
    pub fn new_default() -> Self {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Self {
            alg_id: KDF_ARGON2ID,
            aead_id: AEAD_AES_256_GCM,
            memory: DEFAULT_ARGON2_MEMORY,
            iterations: DEFAULT_ARGON2_ITERATIONS,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
            salt,
            nonce,
        }
    }

    pub fn new_with_params(memory: u32, iterations: u32, parallelism: u32) -> Result<Self> {
        let mut protection = Self::new_default();
        protection.memory = memory;
        protection.iterations = iterations;
        protection.parallelism = parallelism;
        // Validate early so bad parameters fail clearly.
        Params::new(memory, iterations, parallelism, Some(32))
            .map_err(|e| Error::Key(format!("invalid Argon2id parameters: {e}")))?;
        Ok(protection)
    }

    pub fn description(&self) -> String {
        let kdf = match self.alg_id {
            KDF_ARGON2ID => "argon2id",
            _ => "unknown-kdf",
        };
        let aead = match self.aead_id {
            AEAD_AES_256_GCM => "aes-256-gcm",
            _ => "unknown-aead",
        };
        format!(
            "{} (m={}, t={}, p={}) + {}",
            kdf, self.memory, self.iterations, self.parallelism, aead
        )
    }
}

#[derive(Debug, Clone)]
pub struct KeyFile {
    pub key_type: KeyType,
    pub role: KeyRole,
    pub public_key: Option<Vec<u8>>,
    /// Secret material. Encrypted ciphertext when `protection` is present,
    /// otherwise plaintext bytes.
    pub secret: Option<Vec<u8>>,
    pub protection: Option<KeyProtection>,
}

impl KeyFile {
    pub fn create(
        key_type: KeyType,
        role: KeyRole,
        public_key: Option<Vec<u8>>,
        plaintext_secret: Option<Vec<u8>>,
        password: Option<&str>,
    ) -> Result<Self> {
        let (secret, protection) = match (plaintext_secret, password) {
            (Some(plaintext), Some(password)) => {
                Self::validate_secret_len(key_type, &plaintext)?;
                let protection = KeyProtection::new_default();
                let ciphertext = Self::encrypt_secret(
                    key_type,
                    role,
                    public_key.as_deref(),
                    &protection,
                    &plaintext,
                    password,
                )?;
                (Some(ciphertext), Some(protection))
            }
            (Some(plaintext), None) => (Some(plaintext), None),
            (None, None) => (None, None),
            (None, Some(_)) => {
                return Err(Error::Key(
                    "cannot protect a key container that has no secret material".to_string(),
                ))
            }
        };

        let key = Self {
            key_type,
            role,
            public_key,
            secret,
            protection,
        };
        key.validate_material_lengths()?;
        Ok(key)
    }

    pub fn is_protected(&self) -> bool {
        self.protection.is_some()
    }

    pub fn unlock_secret(&self, password: Option<&str>) -> Result<Vec<u8>> {
        let secret = self.secret.as_ref().ok_or_else(|| {
            Error::Key("this key container does not contain secret key material".to_string())
        })?;

        let plaintext = if let Some(protection) = &self.protection {
            let password = password.ok_or_else(|| {
                Error::Key(
                    "key file is password-protected; provide --key-password or --ask-key-password"
                        .to_string(),
                )
            })?;
            Self::decrypt_secret(
                self.key_type,
                self.role,
                self.public_key.as_deref(),
                protection,
                secret,
                password,
            )?
        } else {
            secret.clone()
        };

        Self::validate_secret_len(self.key_type, &plaintext)?;
        Ok(plaintext)
    }

    fn validate_material_lengths(&self) -> Result<()> {
        if let Some(secret) = &self.secret {
            if self.protection.is_none() {
                Self::validate_secret_len(self.key_type, secret)?;
            }
        }
        if let Some(public) = &self.public_key {
            if let Some(expected) = self.key_type.expected_public_len() {
                if public.len() != expected {
                    return Err(Error::Key(format!(
                        "invalid {} public key length: expected {} bytes, got {}",
                        self.key_type.as_str(),
                        expected,
                        public.len()
                    )));
                }
            }
        }
        match self.role {
            KeyRole::Public => {
                if self.secret.is_some() {
                    return Err(Error::Key(
                        "invalid key container: public key role must not contain secret material"
                            .to_string(),
                    ));
                }
                if self.public_key.is_none() && !self.key_type.is_symmetric() {
                    return Err(Error::Key(
                        "invalid key container: public key role requires public key material"
                            .to_string(),
                    ));
                }
            }
            KeyRole::Symmetric => {
                if !self.key_type.is_symmetric() {
                    return Err(Error::Key(format!(
                        "invalid key container: type {} cannot use symmetric role",
                        self.key_type.as_str()
                    )));
                }
                if self.secret.is_none() {
                    return Err(Error::Key(
                        "invalid key container: symmetric key has no secret material".to_string(),
                    ));
                }
            }
            KeyRole::Private => {
                if self.key_type.is_symmetric() {
                    return Err(Error::Key(format!(
                        "invalid key container: symmetric type {} cannot use private role",
                        self.key_type.as_str()
                    )));
                }
                if self.secret.is_none() {
                    return Err(Error::Key(
                        "invalid key container: private key has no secret material".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_secret_len(key_type: KeyType, secret: &[u8]) -> Result<()> {
        if let Some(expected) = key_type.expected_secret_len() {
            if secret.len() != expected {
                return Err(Error::Key(format!(
                    "invalid {} secret key length: expected {} bytes, got {}",
                    key_type.as_str(),
                    expected,
                    secret.len()
                )));
            }
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate_material_lengths()?;

        let mut body = Vec::new();
        body.extend_from_slice(&MAGIC);
        body.push(VERSION);
        body.push(self.key_type.to_byte());
        body.push(self.role.to_byte());

        match &self.protection {
            Some(protection) => {
                body.push(1);
                body.push(protection.alg_id);
                body.push(protection.aead_id);
                body.extend_from_slice(&protection.memory.to_le_bytes());
                body.extend_from_slice(&protection.iterations.to_le_bytes());
                body.extend_from_slice(&protection.parallelism.to_le_bytes());
                body.extend_from_slice(&protection.salt);
                body.extend_from_slice(&protection.nonce);
            }
            None => body.push(0),
        }

        match &self.public_key {
            Some(public) => {
                body.push(1);
                put_bytes(&mut body, public);
            }
            None => body.push(0),
        }

        match &self.secret {
            Some(secret) => {
                body.push(1);
                put_bytes(&mut body, secret);
            }
            None => body.push(0),
        }

        let checksum = blake3::hash(&body);
        body.extend_from_slice(checksum.as_bytes());
        Ok(body)
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < 8 + 1 + 3 + CHECKSUM_LEN {
            return Err(Error::Key(
                "invalid key file: file is too short to be a TKEY container".to_string(),
            ));
        }
        if &data[..8] != MAGIC {
            if data.starts_with(b"TKEY") {
                return Err(Error::Key(
                    "unsupported key container version; regenerate the key with this version"
                        .to_string(),
                ));
            }
            return Err(Error::Key(
                "invalid key file: expected a TKEY key container (regenerate the key with `key generate`)"
                    .to_string(),
            ));
        }
        let version = data[8];
        if version != VERSION {
            return Err(Error::Key(format!(
                "unsupported key container version {version}; expected {VERSION}"
            )));
        }

        let body_len = data.len() - CHECKSUM_LEN;
        let (body, checksum) = data.split_at(body_len);
        let expected_checksum = blake3::hash(body);
        if checksum != expected_checksum.as_bytes() {
            return Err(Error::Key(
                "key file integrity check failed: the container is corrupted, truncated or altered"
                    .to_string(),
            ));
        }

        let mut cursor = SliceReader::new(body);
        let _magic = cursor.read_array::<8>("magic")?;
        let _version = cursor.read_u8("version")?;
        let key_type = KeyType::from_byte(cursor.read_u8("key type")?)?;
        let role = KeyRole::from_byte(cursor.read_u8("key role")?)?;

        let protection = if cursor.read_u8("protection flag")? == 1 {
            let alg_id = cursor.read_u8("KDF algorithm")?;
            let aead_id = cursor.read_u8("AEAD algorithm")?;
            if alg_id != KDF_ARGON2ID {
                return Err(Error::Key(format!(
                    "unsupported key KDF algorithm identifier {alg_id}"
                )));
            }
            if aead_id != AEAD_AES_256_GCM {
                return Err(Error::Key(format!(
                    "unsupported key AEAD algorithm identifier {aead_id}"
                )));
            }
            let memory = cursor.read_u32("Argon2 memory")?;
            let iterations = cursor.read_u32("Argon2 iterations")?;
            let parallelism = cursor.read_u32("Argon2 parallelism")?;
            let salt = cursor.read_array::<SALT_LEN>("Argon2 salt")?;
            let nonce = cursor.read_array::<NONCE_LEN>("AEAD nonce")?;
            Some(KeyProtection {
                alg_id,
                aead_id,
                memory,
                iterations,
                parallelism,
                salt,
                nonce,
            })
        } else {
            None
        };

        let public_key = if cursor.read_u8("public key flag")? == 1 {
            Some(cursor.read_bytes("public key")?)
        } else {
            None
        };

        let secret = if cursor.read_u8("secret key flag")? == 1 {
            Some(cursor.read_bytes("secret key")?)
        } else {
            None
        };

        cursor.finish()?;

        let key = Self {
            key_type,
            role,
            public_key,
            secret,
            protection,
        };
        key.validate_material_lengths()?;
        Ok(key)
    }

    fn encrypt_secret(
        key_type: KeyType,
        role: KeyRole,
        public_key: Option<&[u8]>,
        protection: &KeyProtection,
        plaintext: &[u8],
        password: &str,
    ) -> Result<Vec<u8>> {
        let key = derive_protection_key(protection, password)?;
        let aad = build_aad(key_type, role, protection, public_key);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        cipher
            .encrypt(
                Nonce::from_slice(&protection.nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Key("failed to encrypt key material".to_string()))
    }

    fn decrypt_secret(
        key_type: KeyType,
        role: KeyRole,
        public_key: Option<&[u8]>,
        protection: &KeyProtection,
        ciphertext: &[u8],
        password: &str,
    ) -> Result<Vec<u8>> {
        let key = derive_protection_key(protection, password)?;
        let aad = build_aad(key_type, role, protection, public_key);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
        cipher
            .decrypt(
                Nonce::from_slice(&protection.nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                Error::Key(
                    "unable to unlock key file: incorrect password or corrupted encrypted key material"
                        .to_string(),
                )
            })
    }
}

fn derive_protection_key(protection: &KeyProtection, password: &str) -> Result<[u8; 32]> {
    let params = Params::new(
        protection.memory,
        protection.iterations,
        protection.parallelism,
        Some(32),
    )
    .map_err(|e| Error::Key(format!("invalid Argon2id parameters: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), &protection.salt, &mut key)
        .map_err(|e| Error::Key(format!("key derivation failed: {e}")))?;
    Ok(key)
}

fn build_aad(
    key_type: KeyType,
    role: KeyRole,
    protection: &KeyProtection,
    public_key: Option<&[u8]>,
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(AAD_DOMAIN);
    aad.push(key_type.to_byte());
    aad.push(role.to_byte());
    aad.push(protection.alg_id);
    aad.push(protection.aead_id);
    aad.extend_from_slice(&protection.memory.to_le_bytes());
    aad.extend_from_slice(&protection.iterations.to_le_bytes());
    aad.extend_from_slice(&protection.parallelism.to_le_bytes());
    aad.extend_from_slice(&protection.salt);
    aad.extend_from_slice(&protection.nonce);
    match public_key {
        Some(public) => {
            aad.push(1);
            aad.extend_from_slice(&(public.len() as u32).to_le_bytes());
            aad.extend_from_slice(public);
        }
        None => aad.push(0),
    }
    aad
}

fn put_bytes(out: &mut Vec<u8>, value: &[u8]) {
    let len = u32::try_from(value.len()).expect("value too large for key container");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(value);
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_bytes_n(&mut self, len: usize, field: &str) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| Error::Key(format!("overflow while reading key container field {field}")))?;
        if end > self.data.len() {
            return Err(Error::Key(format!(
                "truncated key container while reading {field}"
            )));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self, field: &str) -> Result<u8> {
        Ok(self.read_bytes_n(1, field)?[0])
    }

    fn read_u32(&mut self, field: &str) -> Result<u32> {
        let b = self.read_bytes_n(4, field)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_array<const N: usize>(&mut self, field: &str) -> Result<[u8; N]> {
        let b = self.read_bytes_n(N, field)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn read_bytes(&mut self, field: &str) -> Result<Vec<u8>> {
        let len = self.read_u32(&format!("{field} length"))? as usize;
        let remaining = self.data.len().saturating_sub(self.pos);
        if len > remaining {
            return Err(Error::Key(format!(
                "truncated key container while reading {field}: declared length {len} exceeds remaining {remaining}"
            )));
        }
        Ok(self.read_bytes_n(len, field)?.to_vec())
    }

    fn finish(self) -> Result<()> {
        if self.pos != self.data.len() {
            return Err(Error::Key(format!(
                "key container contains {} unexpected trailing byte(s)",
                self.data.len() - self.pos
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEncoding {
    Raw,
    Hex,
    Base64,
    Pem,
}

impl KeyEncoding {
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "raw" => Ok(KeyEncoding::Raw),
            "hex" => Ok(KeyEncoding::Hex),
            "base64" => Ok(KeyEncoding::Base64),
            "pem" => Ok(KeyEncoding::Pem),
            other => Err(Error::InvalidParams(format!(
                "unknown key encoding format: {other}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            KeyEncoding::Raw => "raw",
            KeyEncoding::Hex => "hex",
            KeyEncoding::Base64 => "base64",
            KeyEncoding::Pem => "pem",
        }
    }

    pub fn encode(self, container: &[u8]) -> Vec<u8> {
        match self {
            KeyEncoding::Raw => container.to_vec(),
            KeyEncoding::Hex => hex::encode(container).into_bytes(),
            KeyEncoding::Base64 => STANDARD.encode(container).into_bytes(),
            KeyEncoding::Pem => {
                let encoded = STANDARD.encode(container);
                let mut pem = String::new();
                pem.push_str("-----BEGIN TEMS-CRYPT KEY-----\n");
                for chunk in encoded.as_bytes().chunks(64) {
                    pem.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
                    pem.push('\n');
                }
                pem.push_str("-----END TEMS-CRYPT KEY-----\n");
                pem.into_bytes()
            }
        }
    }

    pub fn decode(self, data: &[u8]) -> Result<Vec<u8>> {
        match self {
            KeyEncoding::Raw => Ok(data.to_vec()),
            KeyEncoding::Hex => {
                let text = std::str::from_utf8(data)
                    .map_err(|_| Error::InvalidFormat("invalid hex key file: not UTF-8".to_string()))?;
                let text = text.trim();
                hex::decode(text)
                    .map_err(|e| Error::InvalidFormat(format!("invalid hex key file: {e}")))
            }
            KeyEncoding::Base64 => {
                let text = std::str::from_utf8(data).map_err(|_| {
                    Error::InvalidFormat("invalid base64 key file: not UTF-8".to_string())
                })?;
                let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                STANDARD
                    .decode(compact)
                    .map_err(|e| Error::InvalidFormat(format!("invalid base64 key file: {e}")))
            }
            KeyEncoding::Pem => {
                let text = std::str::from_utf8(data)
                    .map_err(|_| Error::InvalidFormat("invalid PEM key file: not UTF-8".to_string()))?;
                let mut in_block = false;
                let mut saw_header = false;
                let mut saw_footer = false;
                let mut base64_data = String::new();
                for line in text.lines() {
                    let line = line.trim();
                    if line.starts_with("-----BEGIN ") && line.ends_with("-----") {
                        in_block = true;
                        saw_header = true;
                        continue;
                    }
                    if line.starts_with("-----END ") && line.ends_with("-----") {
                        in_block = false;
                        saw_footer = true;
                        continue;
                    }
                    if in_block && !line.is_empty() {
                        base64_data.push_str(line);
                    }
                }
                if !saw_header || !saw_footer || base64_data.is_empty() {
                    return Err(Error::InvalidFormat(
                        "invalid PEM key file: missing or incomplete BEGIN/END block".to_string(),
                    ));
                }
                STANDARD
                    .decode(base64_data)
                    .map_err(|e| Error::InvalidFormat(format!("invalid PEM key file: {e}")))
            }
        }
    }

    pub fn detect(data: &[u8]) -> Result<Self> {
        let trimmed = data.trim_ascii();
        if trimmed.starts_with(b"-----BEGIN ") {
            return Ok(KeyEncoding::Pem);
        }
        if data.starts_with(&MAGIC) {
            return Ok(KeyEncoding::Raw);
        }
        if let Ok(text) = std::str::from_utf8(trimmed) {
            if !text.is_empty()
                && text.len() % 2 == 0
                && text.bytes().all(|b| b.is_ascii_hexdigit())
            {
                if let Ok(decoded) = hex::decode(text) {
                    if decoded.starts_with(&MAGIC) {
                        return Ok(KeyEncoding::Hex);
                    }
                }
            }
        }
        if let Ok(text) = std::str::from_utf8(trimmed) {
            let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            if let Ok(decoded) = STANDARD.decode(&compact) {
                if decoded.starts_with(&MAGIC) {
                    return Ok(KeyEncoding::Base64);
                }
            }
        }
        Err(Error::Key(
            "unable to detect key encoding: expected a raw, hex, base64 or PEM TKEY container"
                .to_string(),
        ))
    }
}

impl KeyFile {
    pub fn encode(&self, encoding: KeyEncoding) -> Result<Vec<u8>> {
        Ok(encoding.encode(&self.to_bytes()?))
    }

    pub fn decode(encoding: KeyEncoding, data: &[u8]) -> Result<Self> {
        let container = encoding.decode(data)?;
        Self::from_bytes(&container)
    }

    pub fn decode_any(data: &[u8]) -> Result<(Self, KeyEncoding)> {
        let encoding = KeyEncoding::detect(data)?;
        let key = Self::decode(encoding, data)?;
        Ok((key, encoding))
    }
}

/// Wrapper used to zeroize plaintext key material when dropped.
pub struct ZeroizingSecret(pub Vec<u8>);

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
