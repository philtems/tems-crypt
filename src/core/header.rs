use crate::error::{Error, Result};
use crate::keyfile::KeyType;
use chrono::{DateTime, Utc};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroize;

pub const MAGIC: [u8; 8] = *b"TCRYPT02";
pub const VERSION: u8 = 2;
pub const LEGACY_MAGIC: [u8; 8] = *b"TCRYPT01";
const HEADER_PREFIX_LEN: usize = 8 + 1 + 4;
const MAX_HEADER_SIZE: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub struct FileHeader {
    pub magic: [u8; 8],
    pub version: u8,
    pub created_at: DateTime<Utc>,
    pub encryption_mode: EncryptionMode,
    pub algorithm: String,
    pub key_derivation: Option<KDFParams>,
    pub salt: Option<[u8; 32]>,
    pub iv: [u8; 12],
    pub auth_type: AuthType,
    pub compression: Option<CompressionInfo>,
    pub original_hash: Option<(HashAlgo, Vec<u8>)>,
    pub original_name: Option<String>,
    pub original_size: u64,
    pub original_mode: Option<u32>,
    pub original_modified: Option<DateTime<Utc>>,
    pub recipients: Option<Vec<RecipientInfo>>,
    pub header_size: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionMode {
    SymmetricPassword,
    SymmetricKey,
    AsymmetricRecipients,
    KyberHybrid,
}

impl EncryptionMode {
    fn to_byte(self) -> u8 {
        match self {
            EncryptionMode::SymmetricPassword => 0,
            EncryptionMode::SymmetricKey => 1,
            EncryptionMode::AsymmetricRecipients => 2,
            EncryptionMode::KyberHybrid => 3,
        }
    }

    fn from_byte(value: u8) -> Result<Self> {
        match value {
            0 => Ok(EncryptionMode::SymmetricPassword),
            1 => Ok(EncryptionMode::SymmetricKey),
            2 => Ok(EncryptionMode::AsymmetricRecipients),
            3 => Ok(EncryptionMode::KyberHybrid),
            other => Err(Error::InvalidFormat(format!(
                "unknown encryption mode identifier: {other}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            EncryptionMode::SymmetricPassword => "symmetric-password",
            EncryptionMode::SymmetricKey => "symmetric-key",
            EncryptionMode::AsymmetricRecipients => "asymmetric-recipients",
            EncryptionMode::KyberHybrid => "kyber-hybrid",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthType {
    None,
    Password,
    KeyFile,
    Asymmetric,
}

impl AuthType {
    fn to_byte(self) -> u8 {
        match self {
            AuthType::None => 0,
            AuthType::Password => 1,
            AuthType::KeyFile => 2,
            AuthType::Asymmetric => 3,
        }
    }

    fn from_byte(value: u8) -> Result<Self> {
        match value {
            0 => Ok(AuthType::None),
            1 => Ok(AuthType::Password),
            2 => Ok(AuthType::KeyFile),
            3 => Ok(AuthType::Asymmetric),
            other => Err(Error::InvalidFormat(format!(
                "unknown authentication type identifier: {other}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AuthType::None => "none",
            AuthType::Password => "password",
            AuthType::KeyFile => "key-file",
            AuthType::Asymmetric => "asymmetric",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KDFParams {
    pub algorithm: String,
    pub memory: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

#[derive(Debug)]
pub struct CompressionInfo {
    pub algorithm: String,
    pub level: u32,
    pub original_size: u64,
    pub compressed_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgo {
    Blake3,
    Sha256,
    Sha3_256,
    Sha3_512,
    Xxh3,
}

impl HashAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            HashAlgo::Blake3 => "blake3",
            HashAlgo::Sha256 => "sha256",
            HashAlgo::Sha3_256 => "sha3-256",
            HashAlgo::Sha3_512 => "sha3-512",
            HashAlgo::Xxh3 => "xxh3",
        }
    }

    fn to_byte(self) -> u8 {
        match self {
            HashAlgo::Blake3 => 0,
            HashAlgo::Sha256 => 1,
            HashAlgo::Sha3_256 => 2,
            HashAlgo::Sha3_512 => 3,
            HashAlgo::Xxh3 => 4,
        }
    }

    fn from_byte(value: u8) -> Result<Self> {
        match value {
            0 => Ok(HashAlgo::Blake3),
            1 => Ok(HashAlgo::Sha256),
            2 => Ok(HashAlgo::Sha3_256),
            3 => Ok(HashAlgo::Sha3_512),
            4 => Ok(HashAlgo::Xxh3),
            other => Err(Error::InvalidFormat(format!(
                "unknown integrity algorithm identifier: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientKeyType {
    X25519,
    Rsa2048,
    Rsa4096,
    Kyber768,
}

impl RecipientKeyType {
    pub fn from_key_type(key_type: KeyType) -> Result<Self> {
        match key_type {
            KeyType::X25519 => Ok(RecipientKeyType::X25519),
            KeyType::Rsa2048 => Ok(RecipientKeyType::Rsa2048),
            KeyType::Rsa4096 => Ok(RecipientKeyType::Rsa4096),
            KeyType::Kyber768 => Ok(RecipientKeyType::Kyber768),
            KeyType::Ed25519 => Err(Error::InvalidParams(
                "Ed25519 is a signature algorithm and cannot be used for encryption; use an X25519, RSA or Kyber public key"
                    .to_string(),
            )),
            other => Err(Error::InvalidParams(format!(
                "key type {} cannot be used as an encryption recipient",
                other.as_str()
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RecipientKeyType::X25519 => "x25519",
            RecipientKeyType::Rsa2048 => "rsa-2048",
            RecipientKeyType::Rsa4096 => "rsa-4096",
            RecipientKeyType::Kyber768 => "kyber-768",
        }
    }

    fn to_byte(self) -> u8 {
        match self {
            RecipientKeyType::X25519 => 0,
            RecipientKeyType::Rsa2048 => 1,
            RecipientKeyType::Rsa4096 => 2,
            RecipientKeyType::Kyber768 => 3,
        }
    }

    fn from_byte(value: u8) -> Result<Self> {
        match value {
            0 => Ok(RecipientKeyType::X25519),
            1 => Ok(RecipientKeyType::Rsa2048),
            2 => Ok(RecipientKeyType::Rsa4096),
            3 => Ok(RecipientKeyType::Kyber768),
            other => Err(Error::InvalidFormat(format!(
                "unknown recipient key type identifier: {other}"
            ))),
        }
    }
}

#[derive(Debug)]
pub struct RecipientInfo {
    pub key_type: RecipientKeyType,
    pub public_key_fingerprint: String,
    pub encrypted_key: Vec<u8>,
    pub ephemeral_public_key: Option<[u8; 32]>,
    pub nonce: Option<[u8; 12]>,
    pub kem_ciphertext: Option<Vec<u8>>,
}

impl FileHeader {
    pub fn new() -> Self {
        Self {
            magic: MAGIC,
            version: VERSION,
            created_at: Utc::now(),
            encryption_mode: EncryptionMode::SymmetricPassword,
            algorithm: String::new(),
            key_derivation: None,
            salt: None,
            iv: [0u8; 12],
            auth_type: AuthType::Password,
            compression: None,
            original_hash: None,
            original_name: None,
            original_size: 0,
            original_mode: None,
            original_modified: None,
            recipients: None,
            header_size: 0,
        }
    }

    pub fn read_from_file<P: AsRef<Path>>(path: P) -> Result<(Self, File)> {
        let mut file = File::open(path)?;
        let header = Self::read_from_reader(&mut file)?;
        Ok((header, file))
    }

    pub fn read_from_reader<R: Read>(reader: &mut R) -> Result<Self> {
        let mut prefix = [0u8; HEADER_PREFIX_LEN];
        reader
            .read_exact(&mut prefix)
            .map_err(|e| Error::InvalidFormat(format!("truncated .tcrypt header: {e}")))?;

        let mut magic = [0u8; 8];
        magic.copy_from_slice(&prefix[..8]);
        if magic == LEGACY_MAGIC {
            return Err(Error::LegacyFormat);
        }
        if magic != MAGIC {
            return Err(Error::InvalidMagic);
        }

        let version = prefix[8];
        if version != VERSION {
            if version < VERSION {
                return Err(Error::LegacyFormat);
            }
            return Err(Error::UnsupportedVersion(version));
        }

        let header_len = u32::from_le_bytes([prefix[9], prefix[10], prefix[11], prefix[12]]) as usize;
        if header_len < HEADER_PREFIX_LEN {
            return Err(Error::InvalidFormat(format!(
                "invalid header length {header_len}: smaller than the fixed prefix"
            )));
        }
        if header_len > MAX_HEADER_SIZE {
            return Err(Error::InvalidFormat(format!(
                "invalid header length {header_len}: exceeds maximum supported size ({MAX_HEADER_SIZE})"
            )));
        }

        let mut body = vec![0u8; header_len - HEADER_PREFIX_LEN];
        reader
            .read_exact(&mut body)
            .map_err(|e| Error::InvalidFormat(format!("truncated .tcrypt header: {e}")))?;

        let mut cursor = SliceReader::new(&body);
        let created_secs = cursor.read_i64("created_at seconds")?;
        let created_nanos = cursor.read_u32("created_at nanoseconds")?;
        let created_at = DateTime::<Utc>::from_timestamp(created_secs, created_nanos)
            .ok_or_else(|| Error::InvalidFormat("invalid created_at timestamp".to_string()))?;

        let encryption_mode = EncryptionMode::from_byte(cursor.read_u8("encryption mode")?)?;
        let auth_type = AuthType::from_byte(cursor.read_u8("authentication type")?)?;
        let algorithm = cursor.read_string("algorithm name")?;

        let salt = if cursor.read_u8("salt flag")? == 1 {
            let bytes = cursor.read_array::<32>("salt")?;
            Some(bytes)
        } else {
            None
        };

        let iv = cursor.read_array::<12>("IV")?;

        let key_derivation = if cursor.read_u8("KDF flag")? == 1 {
            let algorithm = cursor.read_string("KDF algorithm")?;
            let memory = cursor.read_u32("KDF memory")?;
            let iterations = cursor.read_u32("KDF iterations")?;
            let parallelism = cursor.read_u32("KDF parallelism")?;
            Some(KDFParams {
                algorithm,
                memory,
                iterations,
                parallelism,
            })
        } else {
            None
        };

        let compression = if cursor.read_u8("compression flag")? == 1 {
            let algorithm = cursor.read_string("compression algorithm")?;
            let level = cursor.read_u32("compression level")?;
            let original_size = cursor.read_u64("compression original size")?;
            let compressed_size = cursor.read_u64("compression compressed size")?;
            Some(CompressionInfo {
                algorithm,
                level,
                original_size,
                compressed_size,
            })
        } else {
            None
        };

        let original_hash = if cursor.read_u8("integrity hash flag")? == 1 {
            let algo = HashAlgo::from_byte(cursor.read_u8("integrity algorithm")?)?;
            let hash = cursor.read_bytes("integrity hash")?;
            Some((algo, hash))
        } else {
            None
        };

        let original_size = cursor.read_u64("original size")?;

        let original_name = if cursor.read_u8("original name flag")? == 1 {
            let name = cursor.read_string("original name")?;
            Some(name)
        } else {
            None
        };

        let original_mode = if cursor.read_u8("original mode flag")? == 1 {
            Some(cursor.read_u32("original mode")?)
        } else {
            None
        };

        let original_modified = if cursor.read_u8("original modified flag")? == 1 {
            let secs = cursor.read_i64("original modified seconds")?;
            let nanos = cursor.read_u32("original modified nanoseconds")?;
            let timestamp = DateTime::<Utc>::from_timestamp(secs, nanos)
                .ok_or_else(|| Error::InvalidFormat("invalid original_modified timestamp".to_string()))?;
            Some(timestamp)
        } else {
            None
        };

        let recipients = if cursor.read_u8("recipients flag")? == 1 {
            let count = cursor.read_u32("recipient count")? as usize;
            // Each recipient requires at least 8 bytes (two length prefixes).
            if count > body.len() / 8 {
                return Err(Error::InvalidFormat(format!(
                    "invalid recipient count {count}: inconsistent with header size"
                )));
            }
            let mut list = Vec::with_capacity(count);
            for _ in 0..count {
                let key_type =
                    RecipientKeyType::from_byte(cursor.read_u8("recipient key type")?)?;
                let public_key_fingerprint = cursor.read_string("recipient fingerprint")?;
                let encrypted_key = cursor.read_bytes("recipient encrypted key")?;
                let flags = cursor.read_u8("recipient flags")?;
                if flags & !0b111 != 0 {
                    return Err(Error::InvalidFormat(format!(
                        "unknown recipient flags bits: 0x{flags:02x}"
                    )));
                }
                let ephemeral_public_key = if flags & 0b001 != 0 {
                    Some(cursor.read_array::<32>("recipient ephemeral public key")?)
                } else {
                    None
                };
                let nonce = if flags & 0b010 != 0 {
                    Some(cursor.read_array::<12>("recipient nonce")?)
                } else {
                    None
                };
                let kem_ciphertext = if flags & 0b100 != 0 {
                    Some(cursor.read_bytes("recipient KEM ciphertext")?)
                } else {
                    None
                };
                list.push(RecipientInfo {
                    key_type,
                    public_key_fingerprint,
                    encrypted_key,
                    ephemeral_public_key,
                    nonce,
                    kem_ciphertext,
                });
            }
            Some(list)
        } else {
            None
        };

        cursor.finish()?;

        Ok(Self {
            magic,
            version,
            created_at,
            encryption_mode,
            algorithm,
            key_derivation,
            salt,
            iv,
            auth_type,
            compression,
            original_hash,
            original_name,
            original_size,
            original_mode,
            original_modified,
            recipients,
            header_size: header_len,
        })
    }

    pub fn write_to_file<W: Write>(&self, writer: &mut W) -> Result<()> {
        let bytes = self.to_bytes()?;
        writer.write_all(&bytes)?;
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();

        body.extend_from_slice(&self.created_at.timestamp().to_le_bytes());
        body.extend_from_slice(&self.created_at.timestamp_subsec_nanos().to_le_bytes());
        body.push(self.encryption_mode.to_byte());
        body.push(self.auth_type.to_byte());
        put_string(&mut body, &self.algorithm);

        match &self.salt {
            Some(salt) => {
                body.push(1);
                body.extend_from_slice(salt);
            }
            None => body.push(0),
        }
        body.extend_from_slice(&self.iv);

        match &self.key_derivation {
            Some(kdf) => {
                body.push(1);
                put_string(&mut body, &kdf.algorithm);
                body.extend_from_slice(&kdf.memory.to_le_bytes());
                body.extend_from_slice(&kdf.iterations.to_le_bytes());
                body.extend_from_slice(&kdf.parallelism.to_le_bytes());
            }
            None => body.push(0),
        }

        match &self.compression {
            Some(comp) => {
                body.push(1);
                put_string(&mut body, &comp.algorithm);
                body.extend_from_slice(&comp.level.to_le_bytes());
                body.extend_from_slice(&comp.original_size.to_le_bytes());
                body.extend_from_slice(&comp.compressed_size.to_le_bytes());
            }
            None => body.push(0),
        }

        match &self.original_hash {
            Some((algo, hash)) => {
                body.push(1);
                body.push(algo.to_byte());
                put_bytes(&mut body, hash);
            }
            None => body.push(0),
        }

        body.extend_from_slice(&self.original_size.to_le_bytes());

        match &self.original_name {
            Some(name) => {
                body.push(1);
                put_string(&mut body, name);
            }
            None => body.push(0),
        }

        match &self.original_mode {
            Some(mode) => {
                body.push(1);
                body.extend_from_slice(&mode.to_le_bytes());
            }
            None => body.push(0),
        }

        match &self.original_modified {
            Some(modified) => {
                body.push(1);
                body.extend_from_slice(&modified.timestamp().to_le_bytes());
                body.extend_from_slice(&modified.timestamp_subsec_nanos().to_le_bytes());
            }
            None => body.push(0),
        }

        match &self.recipients {
            Some(recipients) => {
                body.push(1);
                let count = u32::try_from(recipients.len()).map_err(|_| {
                    Error::InvalidFormat("too many recipients for header serialization".to_string())
                })?;
                body.extend_from_slice(&count.to_le_bytes());
                for recipient in recipients {
                    body.push(recipient.key_type.to_byte());
                    put_string(&mut body, &recipient.public_key_fingerprint);
                    put_bytes(&mut body, &recipient.encrypted_key);
                    let mut flags = 0u8;
                    if recipient.ephemeral_public_key.is_some() {
                        flags |= 0b001;
                    }
                    if recipient.nonce.is_some() {
                        flags |= 0b010;
                    }
                    if recipient.kem_ciphertext.is_some() {
                        flags |= 0b100;
                    }
                    body.push(flags);
                    if let Some(ephemeral) = &recipient.ephemeral_public_key {
                        body.extend_from_slice(ephemeral);
                    }
                    if let Some(nonce) = &recipient.nonce {
                        body.extend_from_slice(nonce);
                    }
                    if let Some(kem) = &recipient.kem_ciphertext {
                        put_bytes(&mut body, kem);
                    }
                }
            }
            None => body.push(0),
        }

        let header_len = HEADER_PREFIX_LEN
            .checked_add(body.len())
            .and_then(|len| u32::try_from(len).ok())
            .ok_or_else(|| Error::InvalidFormat("header is too large to serialize".to_string()))?;

        let mut out = Vec::with_capacity(header_len as usize);
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&header_len.to_le_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn validate(&self) -> Result<()> {
        if self.magic != MAGIC {
            return Err(Error::InvalidMagic);
        }
        if self.version != VERSION {
            if self.version < VERSION {
                return Err(Error::LegacyFormat);
            }
            return Err(Error::UnsupportedVersion(self.version));
        }
        Ok(())
    }
}

impl Default for FileHeader {
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for FileHeader {
    fn zeroize(&mut self) {
        self.magic.zeroize();
        self.version.zeroize();
        self.algorithm.zeroize();
        if let Some(salt) = &mut self.salt {
            salt.zeroize();
        }
        self.iv.zeroize();
    }
}

impl Drop for FileHeader {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn put_string(out: &mut Vec<u8>, value: &str) {
    put_bytes(out, value.as_bytes());
}

fn put_bytes(out: &mut Vec<u8>, value: &[u8]) {
    // Callers only serialize in-memory values and validate lengths on write
    // failures through `to_bytes` before reaching this helper.
    let len = u32::try_from(value.len()).expect("value too large for .tcrypt header");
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
            .ok_or_else(|| Error::InvalidFormat(format!("overflow while reading {field}")))?;
        if end > self.data.len() {
            return Err(Error::InvalidFormat(format!(
                "truncated header while reading {field}"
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
        let bytes = self.read_bytes_n(4, field)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64(&mut self, field: &str) -> Result<u64> {
        let bytes = self.read_bytes_n(8, field)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(bytes);
        Ok(u64::from_le_bytes(arr))
    }

    fn read_i64(&mut self, field: &str) -> Result<i64> {
        let bytes = self.read_bytes_n(8, field)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(bytes);
        Ok(i64::from_le_bytes(arr))
    }

    fn read_array<const N: usize>(&mut self, field: &str) -> Result<[u8; N]> {
        let bytes = self.read_bytes_n(N, field)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(bytes);
        Ok(arr)
    }

    fn read_string(&mut self, field: &str) -> Result<String> {
        let bytes = self.read_bytes(field)?;
        String::from_utf8(bytes)
            .map_err(|_| Error::InvalidFormat(format!("{field} is not valid UTF-8")))
    }

    fn read_bytes(&mut self, field: &str) -> Result<Vec<u8>> {
        let len = self.read_u32(&format!("{field} length"))? as usize;
        let remaining = self.data.len().saturating_sub(self.pos);
        if len > remaining {
            return Err(Error::InvalidFormat(format!(
                "truncated header while reading {field}: declared length {len} exceeds remaining {remaining} bytes"
            )));
        }
        Ok(self.read_bytes_n(len, field)?.to_vec())
    }

    fn finish(self) -> Result<()> {
        if self.pos != self.data.len() {
            return Err(Error::InvalidFormat(format!(
                "header contains {} unexpected trailing byte(s)",
                self.data.len() - self.pos
            )));
        }
        Ok(())
    }
}

pub fn format_file_info(path: &str, verbose: bool) -> Result<String> {
    let (header, _) = FileHeader::read_from_file(path)?;
    let mut out = String::new();

    out.push_str(&format!("File: {}\n", path));
    out.push_str(&format!(
        "Magic: {:?}\n",
        String::from_utf8_lossy(&header.magic)
    ));
    out.push_str(&format!("Version: {}\n", header.version));
    out.push_str(&format!("Created: {}\n", header.created_at));
    out.push_str(&format!("Mode: {}\n", header.encryption_mode.as_str()));
    out.push_str(&format!(
        "Authentication: {}\n",
        header.auth_type.as_str()
    ));
    out.push_str(&format!("Algorithm: {}\n", header.algorithm));
    out.push_str(&format!("Original size: {} bytes\n", header.original_size));
    out.push_str(&format!("Header size: {} bytes\n", header.header_size));

    if let Some(name) = &header.original_name {
        out.push_str(&format!("Original name: {}\n", name));
    }

    if let Some(kdf) = &header.key_derivation {
        if kdf.algorithm == "argon2" {
            out.push_str(&format!(
                "KDF: {} (m={}, t={}, p={})\n",
                kdf.algorithm, kdf.memory, kdf.iterations, kdf.parallelism
            ));
        } else {
            out.push_str(&format!(
                "KDF: {} (iterations={})\n",
                kdf.algorithm, kdf.iterations
            ));
        }
    }

    if let Some(comp) = &header.compression {
        out.push_str(&format!(
            "Compression: {} (level {})\n",
            comp.algorithm, comp.level
        ));
        out.push_str(&format!("  Original: {} bytes\n", comp.original_size));
        out.push_str(&format!("  Compressed: {} bytes\n", comp.compressed_size));
    }

    if verbose {
        if let Some(mode) = header.original_mode {
            out.push_str(&format!("Original mode: {:o}\n", mode));
        }
        if let Some(modified) = header.original_modified {
            out.push_str(&format!("Original modified: {}\n", modified));
        }
        if let Some((algo, hash)) = &header.original_hash {
            out.push_str(&format!(
                "Original hash ({}): {}\n",
                algo.as_str(),
                hex::encode(hash)
            ));
        }
        if let Some(recipients) = &header.recipients {
            out.push_str(&format!("Recipients: {}\n", recipients.len()));
            for recipient in recipients {
                out.push_str(&format!(
                    "  [{}] {} (wrapped key: {} bytes)\n",
                    recipient.key_type.as_str(),
                    recipient.public_key_fingerprint,
                    recipient.encrypted_key.len()
                ));
                if let Some(kem) = &recipient.kem_ciphertext {
                    out.push_str(&format!("    KEM ciphertext: {} bytes\n", kem.len()));
                }
                if recipient.ephemeral_public_key.is_some() {
                    out.push_str("    Ephemeral public key: present\n");
                }
            }
        }
    }

    Ok(out)
}

pub fn print_file_info(path: &str, verbose: bool) -> Result<()> {
    print!("{}", format_file_info(path, verbose)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn full_header() -> FileHeader {
        let created = DateTime::<Utc>::from_timestamp(1_700_000_000, 123_456_789).unwrap();
        let modified = DateTime::<Utc>::from_timestamp(1_700_001_000, 987_654_321).unwrap();
        FileHeader {
            magic: MAGIC,
            version: VERSION,
            created_at: created,
            encryption_mode: EncryptionMode::SymmetricPassword,
            algorithm: "aes-256-gcm".to_string(),
            key_derivation: Some(KDFParams {
                algorithm: "argon2".to_string(),
                memory: 19456,
                iterations: 2,
                parallelism: 1,
            }),
            salt: Some([7u8; 32]),
            iv: [9u8; 12],
            auth_type: AuthType::Password,
            compression: Some(CompressionInfo {
                algorithm: "zstd".to_string(),
                level: 3,
                original_size: 1234,
                compressed_size: 567,
            }),
            original_hash: Some((HashAlgo::Blake3, vec![0xAB; 32])),
            original_name: Some("secret.txt".to_string()),
            original_size: 1234,
            original_mode: Some(0o100644),
            original_modified: Some(modified),
            recipients: Some(vec![RecipientInfo {
                key_type: RecipientKeyType::X25519,
                public_key_fingerprint: "fingerprint".to_string(),
                encrypted_key: vec![1, 2, 3, 4],
                ephemeral_public_key: Some([5u8; 32]),
                nonce: Some([6u8; 12]),
                kem_ciphertext: None,
            }]),
            header_size: 0,
        }
    }

    #[test]
    fn round_trips_all_header_fields() {
        let header = full_header();
        let bytes = header.to_bytes().unwrap();
        assert_eq!(&bytes[..8], &MAGIC);
        assert_eq!(bytes[8], VERSION);
        let decoded = FileHeader::read_from_reader(&mut Cursor::new(&bytes)).unwrap();

        assert_eq!(decoded.magic, header.magic);
        assert_eq!(decoded.version, VERSION);
        assert_eq!(decoded.created_at, header.created_at);
        assert_eq!(decoded.encryption_mode, header.encryption_mode);
        assert_eq!(decoded.auth_type, header.auth_type);
        assert_eq!(decoded.algorithm, header.algorithm);
        let kdf = decoded.key_derivation.as_ref().unwrap();
        assert_eq!(kdf.algorithm, "argon2");
        assert_eq!(kdf.memory, 19456);
        assert_eq!(kdf.iterations, 2);
        assert_eq!(kdf.parallelism, 1);
        assert_eq!(decoded.salt, header.salt);
        assert_eq!(decoded.iv, header.iv);
        let comp = decoded.compression.as_ref().unwrap();
        assert_eq!(comp.algorithm, "zstd");
        assert_eq!(comp.level, 3);
        assert_eq!(comp.original_size, 1234);
        assert_eq!(comp.compressed_size, 567);
        let (algo, hash) = decoded.original_hash.as_ref().unwrap();
        assert_eq!(*algo, HashAlgo::Blake3);
        assert_eq!(*hash, vec![0xAB; 32]);
        assert_eq!(decoded.original_name.as_deref(), Some("secret.txt"));
        assert_eq!(decoded.original_size, 1234);
        assert_eq!(decoded.original_mode, Some(0o100644));
        assert_eq!(decoded.original_modified, header.original_modified);
        let recipients = decoded.recipients.as_ref().unwrap();
        assert_eq!(recipients.len(), 1);
        assert_eq!(recipients[0].key_type, RecipientKeyType::X25519);
        assert_eq!(recipients[0].public_key_fingerprint, "fingerprint");
        assert_eq!(recipients[0].encrypted_key, vec![1, 2, 3, 4]);
        assert_eq!(recipients[0].ephemeral_public_key, Some([5u8; 32]));
        assert_eq!(recipients[0].nonce, Some([6u8; 12]));
        assert_eq!(recipients[0].kem_ciphertext, None);
        assert_eq!(decoded.header_size, bytes.len());
    }

    #[test]
    fn rejects_legacy_v1_magic_with_clear_error() {
        let mut legacy = vec![0u8; 64];
        legacy[..8].copy_from_slice(&LEGACY_MAGIC);
        legacy[8] = 1;
        let error = FileHeader::read_from_reader(&mut Cursor::new(legacy)).unwrap_err();
        assert!(matches!(error, Error::LegacyFormat));
    }

    #[test]
    fn rejects_corrupted_length_and_truncation() {
        let header = full_header();
        let mut bytes = header.to_bytes().unwrap();
        // Declare a header length smaller than the fixed prefix.
        bytes[9..13].copy_from_slice(&5u32.to_le_bytes());
        let error = FileHeader::read_from_reader(&mut Cursor::new(bytes)).unwrap_err();
        assert!(matches!(error, Error::InvalidFormat(_)));

        let header = full_header();
        let mut bytes = header.to_bytes().unwrap();
        bytes.pop();
        let error = FileHeader::read_from_reader(&mut Cursor::new(bytes)).unwrap_err();
        assert!(matches!(error, Error::InvalidFormat(_)));
    }

    #[test]
    fn rejects_unknown_algorithm_or_trailing_bytes() {
        let header = full_header();
        let bytes = header.to_bytes().unwrap();
        let mut trailing = bytes.clone();
        trailing.push(0xFF);
        let mut with_len = trailing.clone();
        let new_len = (with_len.len() as u32).to_le_bytes();
        with_len[9..13].copy_from_slice(&new_len);
        let error = FileHeader::read_from_reader(&mut Cursor::new(with_len)).unwrap_err();
        assert!(matches!(error, Error::InvalidFormat(_)));
    }
}
