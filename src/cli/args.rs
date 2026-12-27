use std::path::Path;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::error::{validation, validation_with_hint, Result};

#[derive(Parser, Debug)]
#[command(
    name = "tems-crypt",
    version,
    disable_version_flag = true,
    about = "Tool for encrypting, compressing, hashing and managing keys/certificates",
    long_about = None
)]
pub struct Cli {
    /// Run in pure console mode instead of launching the graphical interface
    #[arg(long, global = true)]
    pub console: bool,

    /// Show version information and exit
    #[arg(short = 'v', long = "version", action = clap::ArgAction::SetTrue)]
    pub version: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Encrypt a file or directory
    Encrypt(EncryptArgs),
    /// Decrypt a file or directory
    Decrypt(DecryptArgs),
    /// Calculate hash(es)
    Hash(HashArgs),
    /// Key management
    Key(KeyArgs),
    /// Display information about a .tcrypt file
    Info(InfoArgs),
    /// Verify integrity of an encrypted file
    Verify(VerifyArgs),
    /// Create a detached Ed25519 signature for a file
    Sign(SignArgs),
    /// Verify a detached Ed25519 signature
    VerifySignature(VerifySignatureArgs),
    /// SSL/TLS certificates, CSRs and certificate authorities
    Cert(CertArgs),
    /// Run performance benchmarks
    Benchmark(BenchmarkArgs),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum SymmetricAlgo {
    #[value(name = "aes-256-gcm")]
    Aes256Gcm,
    #[value(name = "chacha20")]
    Chacha20,
}

impl SymmetricAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            SymmetricAlgo::Aes256Gcm => "aes-256-gcm",
            SymmetricAlgo::Chacha20 => "chacha20",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum AsymmetricAlgo {
    #[value(name = "x25519")]
    X25519,
    #[value(name = "rsa-2048")]
    Rsa2048,
    #[value(name = "rsa-4096")]
    Rsa4096,
}

impl AsymmetricAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            AsymmetricAlgo::X25519 => "x25519",
            AsymmetricAlgo::Rsa2048 => "rsa-2048",
            AsymmetricAlgo::Rsa4096 => "rsa-4096",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CompressionAlgo {
    #[value(name = "gz")]
    Gz,
    #[value(name = "zstd")]
    Zstd,
    #[value(name = "xz")]
    Xz,
    #[value(name = "none")]
    None,
}

impl CompressionAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            CompressionAlgo::Gz => "gz",
            CompressionAlgo::Zstd => "zstd",
            CompressionAlgo::Xz => "xz",
            CompressionAlgo::None => "none",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum KdfAlgo {
    #[value(name = "argon2")]
    Argon2,
    #[value(name = "pbkdf2")]
    Pbkdf2,
}

impl KdfAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            KdfAlgo::Argon2 => "argon2",
            KdfAlgo::Pbkdf2 => "pbkdf2",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum IntegrityAlgo {
    #[value(name = "blake3")]
    Blake3,
    #[value(name = "sha3", alias = "sha3-256")]
    Sha3,
    #[value(name = "sha3-512")]
    Sha3_512,
    #[value(name = "sha256")]
    Sha256,
    #[value(name = "xxh3")]
    Xxh3,
    #[value(name = "none")]
    None,
}

impl IntegrityAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            IntegrityAlgo::Blake3 => "blake3",
            IntegrityAlgo::Sha3 => "sha3-256",
            IntegrityAlgo::Sha3_512 => "sha3-512",
            IntegrityAlgo::Sha256 => "sha256",
            IntegrityAlgo::Xxh3 => "xxh3",
            IntegrityAlgo::None => "none",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum HashAlgo {
    #[value(name = "blake3")]
    Blake3,
    #[value(name = "sha256")]
    Sha256,
    #[value(name = "sha3-256")]
    Sha3_256,
    #[value(name = "sha3-512")]
    Sha3_512,
    #[value(name = "xxh3")]
    Xxh3,
    #[value(name = "pbkdf2-sha256")]
    Pbkdf2Sha256,
}

impl HashAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            HashAlgo::Blake3 => "blake3",
            HashAlgo::Sha256 => "sha256",
            HashAlgo::Sha3_256 => "sha3-256",
            HashAlgo::Sha3_512 => "sha3-512",
            HashAlgo::Xxh3 => "xxh3",
            HashAlgo::Pbkdf2Sha256 => "pbkdf2-sha256",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum HashFormat {
    #[value(name = "hex")]
    Hex,
    #[value(name = "base64")]
    Base64,
    #[value(name = "raw")]
    Raw,
    #[value(name = "json")]
    Json,
}

impl HashFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            HashFormat::Hex => "hex",
            HashFormat::Base64 => "base64",
            HashFormat::Raw => "raw",
            HashFormat::Json => "json",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum KeyType {
    #[value(name = "aes-128")]
    Aes128,
    #[value(name = "aes-256")]
    Aes256,
    #[value(name = "chacha20")]
    Chacha20,
    #[value(name = "x25519")]
    X25519,
    #[value(name = "ed25519")]
    Ed25519,
    #[value(name = "rsa-2048")]
    Rsa2048,
    #[value(name = "rsa-3072")]
    Rsa3072,
    #[value(name = "rsa-4096")]
    Rsa4096,
    #[value(name = "ecdsa-p256")]
    EcdsaP256,
    #[value(name = "ecdsa-p384")]
    EcdsaP384,
    #[value(name = "kyber-768")]
    Kyber768,
}

impl KeyType {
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

    pub fn has_public_key(self) -> bool {
        !self.is_symmetric()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum KeyFormat {
    #[value(name = "raw")]
    Raw,
    #[value(name = "pem")]
    Pem,
    #[value(name = "hex")]
    Hex,
    #[value(name = "base64")]
    Base64,
}

impl KeyFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyFormat::Raw => "raw",
            KeyFormat::Pem => "pem",
            KeyFormat::Hex => "hex",
            KeyFormat::Base64 => "base64",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum FingerprintAlgo {
    #[value(name = "blake3")]
    Blake3,
    #[value(name = "sha256")]
    Sha256,
}

impl FingerprintAlgo {
    pub fn as_str(self) -> &'static str {
        match self {
            FingerprintAlgo::Blake3 => "blake3",
            FingerprintAlgo::Sha256 => "sha256",
        }
    }
}

fn count_auth_methods(methods: &[(bool, &'static str)]) -> (usize, Vec<&'static str>) {
    let mut count = 0;
    let mut names = Vec::new();
    for (provided, name) in methods {
        if *provided {
            count += 1;
            names.push(*name);
        }
    }
    (count, names)
}

#[derive(Args, Debug, Clone, Default)]
pub struct KeyPasswordArgs {
    /// Password used to unlock or protect a key container
    #[arg(long = "key-password")]
    pub key_password: Option<String>,

    /// File containing the key container password
    #[arg(long = "key-password-file")]
    pub key_password_file: Option<String>,

    /// Environment variable containing the key container password
    #[arg(long = "key-password-env")]
    pub key_password_env: Option<String>,

    /// Prompt securely for the key container password
    #[arg(long = "ask-key-password")]
    pub ask_key_password: bool,
}

impl KeyPasswordArgs {
    pub fn provided_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.key_password.is_some() {
            names.push("--key-password");
        }
        if self.key_password_file.is_some() {
            names.push("--key-password-file");
        }
        if self.key_password_env.is_some() {
            names.push("--key-password-env");
        }
        if self.ask_key_password {
            names.push("--ask-key-password");
        }
        names
    }

    pub fn is_provided(&self) -> bool {
        !self.provided_names().is_empty()
    }

    pub fn validate_single(&self) -> Result<()> {
        let names = self.provided_names();
        if names.len() > 1 {
            return Err(validation_with_hint(
                "key password",
                format!("multiple key password sources provided: {}", names.join(", ")),
                "Provide at most one key password source",
            ));
        }
        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct EncryptArgs {
    /// Input file or directory
    #[arg(short = 'i', long = "input")]
    pub input: String,

    /// Output file or directory
    #[arg(short = 'o', long = "output")]
    pub output: String,

    /// Password (not recommended for scripts)
    #[arg(short = 'p', long = "password")]
    pub password: Option<String>,

    /// Prompt securely for a password
    #[arg(long = "ask-password")]
    pub ask_password: bool,

    /// File containing the password
    #[arg(long = "password-file")]
    pub password_file: Option<String>,

    /// Environment variable containing the password
    #[arg(long = "password-env")]
    pub password_env: Option<String>,

    /// Key file used for encryption
    #[arg(long = "key-file")]
    pub key_file: Option<String>,

    /// Read key material from standard input
    #[arg(long = "key-stdin")]
    pub key_stdin: bool,

    #[command(flatten)]
    pub key_password: KeyPasswordArgs,

    /// Symmetric algorithm
    #[arg(short = 's', long = "symmetric", value_enum, default_value = "aes-256-gcm")]
    pub symmetric: SymmetricAlgo,

    /// Expected recipient asymmetric algorithm (optional; inferred from recipient keys)
    #[arg(short = 'a', long = "asymmetric", value_enum)]
    pub asymmetric: Option<AsymmetricAlgo>,

    /// Recipient public key file (repeatable; X25519, RSA or Kyber-768)
    #[arg(long = "recipient")]
    pub recipient: Vec<String>,

    /// Legacy marker for Kyber-768 recipient encryption (post-quantum)
    #[arg(long = "kyber-hybrid")]
    pub kyber_hybrid: bool,

    /// Legacy Kyber public key file (repeatable; requires --kyber-hybrid)
    #[arg(long = "recipient-kyber")]
    pub recipient_kyber: Vec<String>,

    /// Compression algorithm
    #[arg(short = 'c', long = "compression", value_enum, default_value = "none")]
    pub compression: CompressionAlgo,

    /// Compression level (gz: 1-9, xz: 1-9, zstd: 1-19, default: 6)
    #[arg(long = "compress-level")]
    pub compress_level: Option<u32>,

    /// Key derivation function
    #[arg(long = "kdf", value_enum)]
    pub kdf: Option<KdfAlgo>,

    /// KDF parameters (e.g. "m=19456,t=2,p=1")
    #[arg(long = "kdf-params")]
    pub kdf_params: Option<String>,

    /// Integrity hash algorithm
    #[arg(long = "integrity", value_enum, default_value = "blake3")]
    pub integrity: IntegrityAlgo,

    /// Preserve file permissions (Unix only)
    #[arg(long = "preserve-mode")]
    pub preserve_mode: bool,

    /// Preserve modification timestamps
    #[arg(long = "preserve-timestamps")]
    pub preserve_timestamps: bool,

    /// Delete original file(s) after successful encryption
    #[arg(long = "remove-original")]
    pub remove_original: bool,

    /// Include hidden files when recursing
    #[arg(long = "include-hidden")]
    pub include_hidden: bool,

    /// Show encryption progress
    #[arg(long = "progress")]
    pub progress: bool,

    /// Process directories recursively
    #[arg(short = 'r', long = "recursive")]
    pub recursive: bool,
}

impl EncryptArgs {
    pub fn compress_level_value(&self) -> u32 {
        self.compress_level.unwrap_or(6)
    }

    pub fn kdf_value(&self) -> KdfAlgo {
        self.kdf.unwrap_or(KdfAlgo::Argon2)
    }

    pub fn validate(&self) -> Result<()> {
        self.key_password.validate_single()?;
        let (auth_count, auth_names) = count_auth_methods(&[
            (self.password.is_some(), "--password"),
            (self.ask_password, "--ask-password"),
            (self.password_file.is_some(), "--password-file"),
            (self.password_env.is_some(), "--password-env"),
            (self.key_file.is_some(), "--key-file"),
            (self.key_stdin, "--key-stdin"),
        ]);

        if !self.recipient_kyber.is_empty() && !self.kyber_hybrid {
            return Err(validation_with_hint(
                "--recipient-kyber",
                "requires --kyber-hybrid",
                "Use --recipient <file> for unified recipient mode, or add --kyber-hybrid",
            ));
        }

        let recipient_files = self.recipient.len() + self.recipient_kyber.len();
        let recipient_mode = recipient_files > 0 || self.kyber_hybrid || self.asymmetric.is_some();

        if recipient_mode {
            if recipient_files == 0 {
                return Err(validation_with_hint(
                    "--recipient",
                    "recipient-based encryption requires at least one recipient public key",
                    "Add --recipient <file> (repeatable for multiple recipients)",
                ));
            }
            if auth_count > 0 {
                return Err(validation_with_hint(
                    "authentication",
                    format!(
                        "recipient-based encryption cannot be combined with {}",
                        auth_names.join(", ")
                    ),
                    "Remove password/key options when encrypting for recipients",
                ));
            }
            if self.kyber_hybrid && self.asymmetric.is_some() {
                return Err(validation(
                    "--asymmetric",
                    "cannot be combined with --kyber-hybrid; recipient types are inferred from recipient keys",
                ));
            }
            if self.kdf.is_some() || self.kdf_params.is_some() {
                return Err(validation(
                    "--kdf/--kdf-params",
                    "cannot be used with recipient-based encryption",
                ));
            }
        } else {
            if auth_count == 0 {
                return Err(validation_with_hint(
                    "authentication",
                    "No authentication method provided",
                    "Use one of --password, --ask-password, --password-file, --password-env, --key-file, --key-stdin, or --recipient",
                ));
            }
            if auth_count > 1 {
                return Err(validation_with_hint(
                    "authentication",
                    format!(
                        "Multiple authentication methods provided: {}",
                        auth_names.join(", ")
                    ),
                    "Provide exactly one authentication method",
                ));
            }
        }

        if self.key_password.is_provided() && self.key_file.is_none() {
            return Err(validation_with_hint(
                "--key-password",
                "key password options require --key-file",
                "Add --key-file <file> or remove the key password option",
            ));
        }

        if !recipient_mode {
            let uses_key_material = self.key_file.is_some() || self.key_stdin;
            if uses_key_material && (self.kdf.is_some() || self.kdf_params.is_some()) {
                return Err(validation_with_hint(
                    "--kdf/--kdf-params",
                    "KDF options cannot be used with --key-file or --key-stdin",
                    "Key-file mode uses the 32-byte symmetric key directly; remove --kdf and --kdf-params",
                ));
            }
            if !uses_key_material {
                crate::kdf::parse_params(self.kdf_value().as_str(), self.kdf_params.as_deref())
                    .map_err(|e| {
                        validation_with_hint(
                            "--kdf-params",
                            e.to_string(),
                            "For argon2 use m=...,t=...,p=...; for pbkdf2 use iterations=N",
                        )
                    })?;
            }
        }

        match self.compression {
            CompressionAlgo::None => {
                if self.compress_level.is_some() {
                    return Err(validation_with_hint(
                        "--compress-level",
                        "cannot be used with --compression none",
                        "Remove --compress-level or choose gz, zstd or xz",
                    ));
                }
            }
            CompressionAlgo::Gz | CompressionAlgo::Xz => {
                if let Some(level) = self.compress_level {
                    if !(1..=9).contains(&level) {
                        return Err(validation_with_hint(
                            "--compress-level",
                            format!("level {level} is out of range for this algorithm"),
                            "Use a value between 1 and 9",
                        ));
                    }
                }
            }
            CompressionAlgo::Zstd => {
                if let Some(level) = self.compress_level {
                    if !(1..=19).contains(&level) {
                        return Err(validation_with_hint(
                            "--compress-level",
                            format!("level {level} is out of range for zstd"),
                            "Use a value between 1 and 19",
                        ));
                    }
                }
            }
        }

        if Path::new(&self.input).is_dir() && !self.recursive {
            return Err(validation_with_hint(
                "--recursive",
                "input is a directory",
                "Add --recursive (-r) to process directories",
            ));
        }

        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct DecryptArgs {
    /// Input .tcrypt file or directory
    #[arg(short = 'i', long = "input")]
    pub input: String,

    /// Output file or directory
    #[arg(short = 'o', long = "output")]
    pub output: String,

    /// Password
    #[arg(short = 'p', long = "password")]
    pub password: Option<String>,

    /// Prompt securely for a password
    #[arg(long = "ask-password")]
    pub ask_password: bool,

    /// File containing the password
    #[arg(long = "password-file")]
    pub password_file: Option<String>,

    /// Environment variable containing the password
    #[arg(long = "password-env")]
    pub password_env: Option<String>,

    /// Key file used for decryption
    #[arg(long = "key-file")]
    pub key_file: Option<String>,

    /// Read key material from standard input
    #[arg(long = "key-stdin")]
    pub key_stdin: bool,

    #[command(flatten)]
    pub key_password: KeyPasswordArgs,

    /// Private key for asymmetric decryption
    #[arg(long = "private-key")]
    pub private_key: Option<String>,

    /// Use Kyber-768 hybrid decryption (post-quantum)
    #[arg(long = "kyber-hybrid")]
    pub kyber_hybrid: bool,

    /// Private Kyber key file for hybrid decryption
    #[arg(long = "private-kyber")]
    pub private_kyber: Option<String>,

    /// Do not automatically decompress
    #[arg(long = "no-decompress")]
    pub no_decompress: bool,

    /// Verify integrity after decryption
    #[arg(long = "verify-integrity")]
    pub verify_integrity: bool,

    /// Restore original file permissions
    #[arg(long = "restore-mode")]
    pub restore_mode: bool,

    /// Restore original timestamps
    #[arg(long = "restore-timestamps")]
    pub restore_timestamps: bool,

    /// Delete encrypted file(s) after successful decryption
    #[arg(long = "remove-encrypted")]
    pub remove_encrypted: bool,

    /// Show decryption progress
    #[arg(long = "progress")]
    pub progress: bool,

    /// Do not overwrite existing files
    #[arg(long = "no-clobber")]
    pub no_clobber: bool,
}

impl DecryptArgs {
    pub fn validate(&self) -> Result<()> {
        self.key_password.validate_single()?;
        let (standard_auth_count, standard_auth_names) = count_auth_methods(&[
            (self.password.is_some(), "--password"),
            (self.ask_password, "--ask-password"),
            (self.password_file.is_some(), "--password-file"),
            (self.password_env.is_some(), "--password-env"),
            (self.key_file.is_some(), "--key-file"),
            (self.key_stdin, "--key-stdin"),
        ]);

        if self.kyber_hybrid {
            if self.private_kyber.is_none() {
                return Err(validation_with_hint(
                    "--private-kyber",
                    "--kyber-hybrid requires a Kyber private key file",
                    "Add --private-kyber <file>, or use --private-key <file> without --kyber-hybrid",
                ));
            }
            if self.private_key.is_some() {
                return Err(validation_with_hint(
                    "--kyber-hybrid",
                    "--kyber-hybrid cannot be combined with --private-key",
                    "Use --private-kyber with --kyber-hybrid, or use --private-key alone for unified recipient decryption",
                ));
            }
            if standard_auth_count > 0 {
                return Err(validation_with_hint(
                    "authentication",
                    format!(
                        "--kyber-hybrid cannot be combined with {}",
                        standard_auth_names.join(", ")
                    ),
                    "Remove the password/key options when using --kyber-hybrid",
                ));
            }
        } else {
            if self.private_kyber.is_some() {
                return Err(validation_with_hint(
                    "--private-kyber",
                    "requires --kyber-hybrid",
                    "Add --kyber-hybrid, or use --private-key for any asymmetric key container",
                ));
            }
            let (auth_count, auth_names) = count_auth_methods(&[
                (self.password.is_some(), "--password"),
                (self.ask_password, "--ask-password"),
                (self.password_file.is_some(), "--password-file"),
                (self.password_env.is_some(), "--password-env"),
                (self.key_file.is_some(), "--key-file"),
                (self.key_stdin, "--key-stdin"),
                (self.private_key.is_some(), "--private-key"),
            ]);
            if auth_count == 0 {
                return Err(validation_with_hint(
                    "authentication",
                    "No authentication method provided",
                    "Use one of --password, --ask-password, --password-file, --password-env, --key-file, --key-stdin or --private-key",
                ));
            }
            if auth_count > 1 {
                return Err(validation_with_hint(
                    "authentication",
                    format!(
                        "Multiple authentication methods provided: {}",
                        auth_names.join(", ")
                    ),
                    "Provide exactly one authentication method",
                ));
            }
        }

        if self.key_password.is_provided()
            && self.key_file.is_none()
            && self.private_key.is_none()
            && self.private_kyber.is_none()
        {
            return Err(validation_with_hint(
                "--key-password",
                "key password options require --key-file, --private-key or --private-kyber",
                "Add a key file option or remove the key password option",
            ));
        }

        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct HashArgs {
    /// File to hash (or - for stdin)
    #[arg(short = 'i', long = "input")]
    pub input: Option<String>,

    /// Read from standard input
    #[arg(long = "stdin")]
    pub stdin: bool,

    /// Single hash algorithm
    #[arg(short = 'a', long = "algorithm", value_enum)]
    pub algorithm: Option<HashAlgo>,

    /// Comma-separated list of algorithms
    #[arg(long = "algorithms", value_delimiter = ',', value_enum)]
    pub algorithms: Option<Vec<HashAlgo>>,

    /// Write hash output to a file
    #[arg(long = "output")]
    pub output: Option<String>,

    /// Output format
    #[arg(long = "format", value_enum, default_value = "hex")]
    pub format: HashFormat,

    /// Salt value for keyed hashing
    #[arg(long = "salt")]
    pub salt: Option<String>,

    /// File containing salt bytes
    #[arg(long = "salt-file")]
    pub salt_file: Option<String>,

    /// Iteration count (for PBKDF2)
    #[arg(long = "iterations")]
    pub iterations: Option<u32>,

    /// Verify hash against expected value
    #[arg(long = "check")]
    pub check: Option<String>,

    /// Include hidden files when recursing
    #[arg(long = "include-hidden")]
    pub include_hidden: bool,

    /// Hash all files in a directory recursively
    #[arg(short = 'r', long = "recursive")]
    pub recursive: bool,
}

impl HashArgs {
    pub fn algorithm_value(&self) -> HashAlgo {
        self.algorithm.unwrap_or(HashAlgo::Blake3)
    }

    pub fn validate(&self) -> Result<()> {
        if self.stdin && self.input.is_some() {
            return Err(validation_with_hint(
                "--stdin/--input",
                "--stdin cannot be combined with --input",
                "Provide either --input <file> or --stdin",
            ));
        }
        if !self.stdin && self.input.is_none() {
            return Err(validation_with_hint(
                "--input",
                "No input specified",
                "Provide --input <file> or use --stdin",
            ));
        }
        if self.algorithms.is_some() && self.algorithm.is_some() {
            return Err(validation_with_hint(
                "--algorithm/--algorithms",
                "--algorithm and --algorithms are mutually exclusive",
                "Use --algorithm for one hash or --algorithms for several",
            ));
        }
        if self.salt.is_some() && self.salt_file.is_some() {
            return Err(validation_with_hint(
                "--salt/--salt-file",
                "--salt and --salt-file are mutually exclusive",
                "Provide either --salt or --salt-file",
            ));
        }
        if self.check.is_some() && self.algorithms.is_some() {
            return Err(validation_with_hint(
                "--check",
                "--check only supports a single algorithm",
                "Use --algorithm with --check",
            ));
        }
        if self.check.is_some()
            && !matches!(self.format, HashFormat::Hex | HashFormat::Base64)
        {
            return Err(validation_with_hint(
                "--check",
                "--check requires --format hex or --format base64",
                "Use --format hex (default) or --format base64 with --check",
            ));
        }
        if matches!(self.format, HashFormat::Raw) {
            if let Some(list) = &self.algorithms {
                if list.len() > 1 {
                    return Err(validation_with_hint(
                        "--format raw",
                        "raw binary output cannot be used with multiple hash algorithms",
                        "Select a single algorithm or use hex/base64/json output",
                    ));
                }
            }
        }

        let is_directory = self
            .input
            .as_deref()
            .map(|p| Path::new(p).is_dir())
            .unwrap_or(false);

        if is_directory {
            if !self.recursive {
                return Err(validation_with_hint(
                    "--recursive",
                    "input is a directory",
                    "Add --recursive (-r) to hash directories",
                ));
            }
            if self.output.is_some() {
                return Err(validation(
                    "--output",
                    "cannot be used when hashing a directory",
                ));
            }
            if self.check.is_some() {
                return Err(validation(
                    "--check",
                    "cannot be used when hashing a directory",
                ));
            }
            if matches!(self.format, HashFormat::Raw) {
                return Err(validation_with_hint(
                    "--format raw",
                    "raw binary output cannot be used when hashing a directory",
                    "Use hex, base64 or json output for directory hashing",
                ));
            }
        } else if self.recursive && self.check.is_some() {
            return Err(validation_with_hint(
                "--check",
                "--check cannot be combined with --recursive",
                "Remove --recursive or --check",
            ));
        }

        if let Some(iterations) = self.iterations {
            if iterations == 0 {
                return Err(validation_with_hint(
                    "--iterations",
                    "iteration count must be greater than zero",
                    "Use a positive integer such as 100000",
                ));
            }
            let uses_pbkdf2 = match &self.algorithms {
                Some(list) => list.contains(&HashAlgo::Pbkdf2Sha256),
                None => self.algorithm_value() == HashAlgo::Pbkdf2Sha256,
            };
            if !uses_pbkdf2 {
                return Err(validation_with_hint(
                    "--iterations",
                    "--iterations only applies to the pbkdf2-sha256 algorithm",
                    "Remove --iterations or select pbkdf2-sha256",
                ));
            }
        }

        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct KeyArgs {
    #[command(subcommand)]
    pub command: KeyCommand,
}

#[derive(Subcommand, Debug)]
pub enum KeyCommand {
    /// Generate a new key or key pair
    Generate(KeyGenerateArgs),
    /// Display information about a key file
    Info(KeyInfoArgs),
    /// Calculate a cryptographic fingerprint of a key file
    Fingerprint(KeyFingerprintArgs),
    /// Convert a key between encoding formats
    Convert(KeyConvertArgs),
}

#[derive(Args, Debug)]
pub struct KeyGenerateArgs {
    /// Key type
    #[arg(long = "type", value_enum, default_value = "aes-256")]
    pub key_type: KeyType,

    /// Output file for the private/secret key
    #[arg(long = "output")]
    pub output: String,

    /// Output file for the public key (asymmetric types only)
    #[arg(long = "public")]
    pub public: Option<String>,

    /// Key encoding format
    #[arg(long = "format", value_enum, default_value = "raw")]
    pub format: KeyFormat,

    /// Generate a deterministic key from a seed phrase (symmetric types only)
    #[arg(long = "seed-from-password")]
    pub seed_from_password: Option<String>,

    /// Protect the key with a password
    #[arg(long = "encrypt")]
    pub encrypt: bool,

    /// Prompt securely for the protection password
    #[arg(long = "ask-password")]
    pub ask_password: bool,

    /// Do not protect the key
    #[arg(long = "no-encrypt")]
    pub no_encrypt: bool,

    /// File permissions in octal (e.g. 600)
    #[arg(long = "permissions")]
    pub permissions: Option<String>,

    #[command(flatten)]
    pub key_password: KeyPasswordArgs,
}

impl KeyGenerateArgs {
    pub fn validate(&self) -> Result<()> {
        if self.seed_from_password.is_some() && !self.key_type.is_symmetric() {
            return Err(validation_with_hint(
                "--seed-from-password",
                "deterministic seed generation is only supported for symmetric key types",
                "Use aes-128, aes-256 or chacha20 with --seed-from-password",
            ));
        }
        if self.public.is_some() && !self.key_type.has_public_key() {
            return Err(validation_with_hint(
                "--public",
                "symmetric key types do not have a public key file",
                "Remove --public or choose an asymmetric key type",
            ));
        }
        if self.encrypt && self.no_encrypt {
            return Err(validation(
                "--encrypt/--no-encrypt",
                "these options are mutually exclusive",
            ));
        }

        let mut password_sources = self.key_password.provided_names();
        if self.ask_password {
            password_sources.push("--ask-password");
        }
        if password_sources.len() > 1 {
            return Err(validation_with_hint(
                "key password",
                format!(
                    "multiple protection password sources provided: {}",
                    password_sources.join(", ")
                ),
                "Provide exactly one protection password source",
            ));
        }
        if self.no_encrypt && !password_sources.is_empty() {
            return Err(validation_with_hint(
                "--no-encrypt",
                format!(
                    "--no-encrypt cannot be combined with {}",
                    password_sources.join(", ")
                ),
                "Remove --no-encrypt or remove the password source",
            ));
        }
        if self.encrypt && password_sources.is_empty() {
            return Err(validation_with_hint(
                "--encrypt",
                "--encrypt requires a protection password source",
                "Use --ask-password, --ask-key-password, --key-password, --key-password-file or --key-password-env",
            ));
        }
        if let Some(permissions) = &self.permissions {
            let parsed = u32::from_str_radix(permissions, 8).map_err(|_| {
                validation_with_hint(
                    "--permissions",
                    format!("'{permissions}' is not a valid octal mode"),
                    "Use octal digits, for example 600 or 640",
                )
            })?;
            if parsed > 0o7777 {
                return Err(validation_with_hint(
                    "--permissions",
                    format!("mode '{permissions}' is out of range"),
                    "Use a mode between 0000 and 7777",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct KeyInfoArgs {
    /// Key file to inspect
    #[arg(long = "key-file")]
    pub key_file: String,

    /// Show additional details
    #[arg(long = "verbose")]
    pub verbose: bool,
}

#[derive(Args, Debug)]
pub struct KeyFingerprintArgs {
    /// Key file to fingerprint
    #[arg(long = "key-file")]
    pub key_file: String,

    /// Fingerprint hash algorithm
    #[arg(long = "algorithm", value_enum, default_value = "blake3")]
    pub algorithm: FingerprintAlgo,

    #[command(flatten)]
    pub key_password: KeyPasswordArgs,
}

impl KeyFingerprintArgs {
    pub fn validate(&self) -> Result<()> {
        self.key_password.validate_single()
    }
}

#[derive(Args, Debug)]
pub struct KeyConvertArgs {
    /// Input key file
    #[arg(long = "input")]
    pub input: String,

    /// Output key file
    #[arg(long = "output")]
    pub output: String,

    /// Source encoding
    #[arg(long = "from", value_enum)]
    pub from: KeyFormat,

    /// Target encoding
    #[arg(long = "to", value_enum)]
    pub to: KeyFormat,
}

#[derive(Args, Debug)]
pub struct InfoArgs {
    /// Encrypted .tcrypt file to inspect
    #[arg(short = 'i', long = "input")]
    pub input: String,

    /// Show additional metadata
    #[arg(long = "verbose")]
    pub verbose: bool,
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Encrypted .tcrypt file to verify
    #[arg(short = 'i', long = "input")]
    pub input: String,

    /// Password used for decryption
    #[arg(short = 'p', long = "password")]
    pub password: Option<String>,

    /// Prompt securely for the decryption password
    #[arg(long = "ask-password")]
    pub ask_password: bool,

    /// File containing the decryption password
    #[arg(long = "password-file")]
    pub password_file: Option<String>,

    /// Environment variable containing the decryption password
    #[arg(long = "password-env")]
    pub password_env: Option<String>,

    /// Key file used for decryption
    #[arg(long = "key-file")]
    pub key_file: Option<String>,

    /// Read key material from standard input
    #[arg(long = "key-stdin")]
    pub key_stdin: bool,

    /// Private key for asymmetric or hybrid decryption
    #[arg(long = "private-key")]
    pub private_key: Option<String>,

    /// Legacy Kyber-768 hybrid verification marker
    #[arg(long = "kyber-hybrid")]
    pub kyber_hybrid: bool,

    /// Private Kyber key file for legacy hybrid verification
    #[arg(long = "private-kyber")]
    pub private_kyber: Option<String>,

    #[command(flatten)]
    pub key_password: KeyPasswordArgs,
}

impl VerifyArgs {
    pub fn validate(&self) -> Result<()> {
        self.key_password.validate_single()?;
        let (standard_auth_count, standard_auth_names) = count_auth_methods(&[
            (self.password.is_some(), "--password"),
            (self.ask_password, "--ask-password"),
            (self.password_file.is_some(), "--password-file"),
            (self.password_env.is_some(), "--password-env"),
            (self.key_file.is_some(), "--key-file"),
            (self.key_stdin, "--key-stdin"),
        ]);

        if self.kyber_hybrid {
            if self.private_kyber.is_none() {
                return Err(validation_with_hint(
                    "--private-kyber",
                    "--kyber-hybrid requires a Kyber private key file",
                    "Add --private-kyber <file>, or use --private-key <file> without --kyber-hybrid",
                ));
            }
            if self.private_key.is_some() {
                return Err(validation_with_hint(
                    "--kyber-hybrid",
                    "--kyber-hybrid cannot be combined with --private-key",
                    "Use --private-kyber with --kyber-hybrid, or use --private-key alone",
                ));
            }
            if standard_auth_count > 0 {
                return Err(validation_with_hint(
                    "authentication",
                    format!(
                        "--kyber-hybrid cannot be combined with {}",
                        standard_auth_names.join(", ")
                    ),
                    "Remove the password/key options when using --kyber-hybrid",
                ));
            }
        } else {
            if self.private_kyber.is_some() {
                return Err(validation_with_hint(
                    "--private-kyber",
                    "requires --kyber-hybrid",
                    "Add --kyber-hybrid, or use --private-key for any asymmetric key container",
                ));
            }
            let (auth_count, auth_names) = count_auth_methods(&[
                (self.password.is_some(), "--password"),
                (self.ask_password, "--ask-password"),
                (self.password_file.is_some(), "--password-file"),
                (self.password_env.is_some(), "--password-env"),
                (self.key_file.is_some(), "--key-file"),
                (self.key_stdin, "--key-stdin"),
                (self.private_key.is_some(), "--private-key"),
            ]);
            if auth_count == 0 {
                return Err(validation_with_hint(
                    "authentication",
                    "No authentication method provided",
                    "Use one of --password, --ask-password, --password-file, --password-env, --key-file, --key-stdin or --private-key",
                ));
            }
            if auth_count > 1 {
                return Err(validation_with_hint(
                    "authentication",
                    format!(
                        "Multiple authentication methods provided: {}",
                        auth_names.join(", ")
                    ),
                    "Provide exactly one authentication method",
                ));
            }
        }

        if self.key_password.is_provided()
            && self.key_file.is_none()
            && self.private_key.is_none()
            && self.private_kyber.is_none()
        {
            return Err(validation_with_hint(
                "--key-password",
                "key password options require --key-file, --private-key or --private-kyber",
                "Add a key file option or remove the key password option",
            ));
        }
        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct SignArgs {
    /// File to sign
    #[arg(short = 'i', long = "input")]
    pub input: String,

    /// Ed25519 private key container
    #[arg(long = "private-key")]
    pub private_key: String,

    /// Detached signature output file (default: <input>.sig)
    #[arg(short = 'o', long = "output")]
    pub output: Option<String>,

    #[command(flatten)]
    pub key_password: KeyPasswordArgs,
}

impl SignArgs {
    pub fn validate(&self) -> Result<()> {
        self.key_password.validate_single()?;
        if let Some(output) = &self.output {
            if output == &self.input {
                return Err(validation_with_hint(
                    "--output",
                    "signature output file must be different from the input file",
                    "Choose another output path or omit --output to use <input>.sig",
                ));
            }
        }
        Ok(())
    }

    pub fn output_path(&self) -> String {
        self.output
            .clone()
            .unwrap_or_else(|| format!("{}.sig", self.input))
    }
}

#[derive(Args, Debug)]
pub struct VerifySignatureArgs {
    /// File whose signature must be verified
    #[arg(short = 'i', long = "input")]
    pub input: String,

    /// Detached signature file
    #[arg(long = "signature")]
    pub signature: String,

    /// Ed25519 public key container
    #[arg(long = "public-key")]
    pub public_key: String,
}

#[derive(Args, Debug)]
pub struct BenchmarkArgs {
    /// Comma-separated list of algorithms to benchmark
    #[arg(
        long = "algorithms",
        default_value = "aes-256-gcm,chacha20,blake3,sha256,xxh3,kyber-768"
    )]
    pub algorithms: String,

    /// Test data size in bytes
    #[arg(long = "data-size", default_value_t = 104_857_600)]
    pub data_size: usize,
}

impl BenchmarkArgs {
    pub const ALLOWED_ALGORITHMS: &'static [&'static str] = &[
        "aes-256-gcm",
        "chacha20",
        "blake3",
        "sha256",
        "sha3-256",
        "sha3-512",
        "xxh3",
        "kyber-768",
    ];

    pub fn validate(&self) -> Result<()> {
        if self.algorithms.trim().is_empty() {
            return Err(validation_with_hint(
                "--algorithms",
                "algorithm list cannot be empty",
                "Provide at least one algorithm name",
            ));
        }
        for algo in self.algorithms.split(',') {
            let algo = algo.trim();
            if algo.is_empty() {
                return Err(validation_with_hint(
                    "--algorithms",
                    "algorithm list contains an empty entry",
                    "Remove stray commas",
                ));
            }
            if !Self::ALLOWED_ALGORITHMS.contains(&algo) {
                return Err(validation_with_hint(
                    "--algorithms",
                    format!(
                        "unknown algorithm '{algo}' (allowed: {})",
                        Self::ALLOWED_ALGORITHMS.join(", ")
                    ),
                    "Use one of the listed algorithm names",
                ));
            }
        }
        if self.data_size == 0 {
            return Err(validation_with_hint(
                "--data-size",
                "data size must be greater than zero",
                "Provide a positive number of bytes",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CertFormatArg {
    #[value(name = "pem")]
    Pem,
    #[value(name = "der")]
    Der,
}

impl CertFormatArg {
    pub fn as_str(self) -> &'static str {
        match self {
            CertFormatArg::Pem => "pem",
            CertFormatArg::Der => "der",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum SignatureHashArg {
    #[value(name = "sha256")]
    Sha256,
    #[value(name = "sha384")]
    Sha384,
    #[value(name = "sha512")]
    Sha512,
}

impl SignatureHashArg {
    pub fn as_str(self) -> &'static str {
        match self {
            SignatureHashArg::Sha256 => "sha256",
            SignatureHashArg::Sha384 => "sha384",
            SignatureHashArg::Sha512 => "sha512",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CertKeyUsageArg {
    #[value(name = "digital-signature")]
    DigitalSignature,
    #[value(name = "content-commitment")]
    ContentCommitment,
    #[value(name = "key-encipherment")]
    KeyEncipherment,
    #[value(name = "data-encipherment")]
    DataEncipherment,
    #[value(name = "key-agreement")]
    KeyAgreement,
    #[value(name = "key-cert-sign")]
    KeyCertSign,
    #[value(name = "crl-sign")]
    CrlSign,
    #[value(name = "encipher-only")]
    EncipherOnly,
    #[value(name = "decipher-only")]
    DecipherOnly,
}

impl CertKeyUsageArg {
    pub fn as_str(self) -> &'static str {
        match self {
            CertKeyUsageArg::DigitalSignature => "digital-signature",
            CertKeyUsageArg::ContentCommitment => "content-commitment",
            CertKeyUsageArg::KeyEncipherment => "key-encipherment",
            CertKeyUsageArg::DataEncipherment => "data-encipherment",
            CertKeyUsageArg::KeyAgreement => "key-agreement",
            CertKeyUsageArg::KeyCertSign => "key-cert-sign",
            CertKeyUsageArg::CrlSign => "crl-sign",
            CertKeyUsageArg::EncipherOnly => "encipher-only",
            CertKeyUsageArg::DecipherOnly => "decipher-only",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CertEkuArg {
    #[value(name = "any")]
    Any,
    #[value(name = "server-auth")]
    ServerAuth,
    #[value(name = "client-auth")]
    ClientAuth,
    #[value(name = "code-signing")]
    CodeSigning,
    #[value(name = "email-protection")]
    EmailProtection,
    #[value(name = "time-stamping")]
    TimeStamping,
    #[value(name = "ocsp-signing")]
    OcspSigning,
}

impl CertEkuArg {
    pub fn as_str(self) -> &'static str {
        match self {
            CertEkuArg::Any => "any",
            CertEkuArg::ServerAuth => "server-auth",
            CertEkuArg::ClientAuth => "client-auth",
            CertEkuArg::CodeSigning => "code-signing",
            CertEkuArg::EmailProtection => "email-protection",
            CertEkuArg::TimeStamping => "time-stamping",
            CertEkuArg::OcspSigning => "ocsp-signing",
        }
    }
}

#[derive(Args, Debug, Clone, Default)]
pub struct CertSubjectArgs {
    /// Common Name (CN)
    #[arg(long = "common-name")]
    pub common_name: Option<String>,
    /// Organization (O)
    #[arg(long = "organization")]
    pub organization: Option<String>,
    /// Organizational Unit (OU)
    #[arg(long = "organizational-unit")]
    pub organizational_unit: Option<String>,
    /// Country (C)
    #[arg(long = "country")]
    pub country: Option<String>,
    /// State or province (ST)
    #[arg(long = "state")]
    pub state: Option<String>,
    /// Locality (L)
    #[arg(long = "locality")]
    pub locality: Option<String>,
    /// Email address in the subject
    #[arg(long = "email")]
    pub email: Option<String>,
}

impl CertSubjectArgs {
    pub fn is_empty(&self) -> bool {
        self.common_name.is_none()
            && self.organization.is_none()
            && self.organizational_unit.is_none()
            && self.country.is_none()
            && self.state.is_none()
            && self.locality.is_none()
            && self.email.is_none()
    }
}

#[derive(Args, Debug, Clone, Default)]
pub struct CertSanArgs {
    /// DNS subject alternative name (repeatable)
    #[arg(long = "san-dns")]
    pub san_dns: Vec<String>,
    /// IP subject alternative name (repeatable)
    #[arg(long = "san-ip")]
    pub san_ip: Vec<String>,
    /// URI subject alternative name (repeatable)
    #[arg(long = "san-uri")]
    pub san_uri: Vec<String>,
    /// Email subject alternative name (repeatable)
    #[arg(long = "san-email")]
    pub san_email: Vec<String>,
}

impl CertSanArgs {
    pub fn is_empty(&self) -> bool {
        self.san_dns.is_empty()
            && self.san_ip.is_empty()
            && self.san_uri.is_empty()
            && self.san_email.is_empty()
    }
}

#[derive(Args, Debug, Clone, Default)]
pub struct CertExtensionArgs {
    /// Key usage (repeatable or comma-separated)
    #[arg(long = "key-usage", value_delimiter = ',', value_enum)]
    pub key_usage: Vec<CertKeyUsageArg>,
    /// Extended key usage (repeatable or comma-separated)
    #[arg(long = "extended-key-usage", value_delimiter = ',', value_enum)]
    pub extended_key_usage: Vec<CertEkuArg>,
    /// Emit a CA certificate (BasicConstraints CA:TRUE)
    #[arg(long = "ca")]
    pub ca: bool,
    /// Maximum CA path length (requires --ca)
    #[arg(long = "path-len")]
    pub path_len: Option<u8>,
    /// CRL distribution point URI (repeatable, certificates only)
    #[arg(long = "crl-url")]
    pub crl_url: Vec<String>,
    /// OCSP responder URI for Authority Information Access (certificates only)
    #[arg(long = "ocsp-url")]
    pub ocsp_url: Option<String>,
    /// CA issuer certificate URI for Authority Information Access (certificates only)
    #[arg(long = "ca-issuer-url")]
    pub ca_issuer_url: Option<String>,
    /// Certificate policy OID (repeatable, certificates only)
    #[arg(long = "policy-oid")]
    pub policy_oid: Vec<String>,
    /// Custom extension as OID:critical|noncritical:HEX_DER (repeatable, certificates only)
    #[arg(long = "custom-extension")]
    pub custom_extension: Vec<String>,
}

impl CertExtensionArgs {
    pub fn validate(&self, force_ca: bool) -> Result<()> {
        if self.path_len.is_some() && !(self.ca || force_ca) {
            return Err(validation_with_hint(
                "--path-len",
                "requires --ca",
                "Add --ca or remove --path-len",
            ));
        }
        for oid in &self.policy_oid {
            crate::cert::validate_oid(oid)
                .map_err(|e| validation("--policy-oid", e.to_string()))?;
        }
        for spec in &self.custom_extension {
            crate::cert::parse_custom_extension_spec(spec)
                .map_err(|e| validation("--custom-extension", e.to_string()))?;
        }
        Ok(())
    }

    pub fn validate_csr(&self) -> Result<()> {
        if !self.crl_url.is_empty()
            || self.ocsp_url.is_some()
            || self.ca_issuer_url.is_some()
            || !self.policy_oid.is_empty()
            || !self.custom_extension.is_empty()
        {
            return Err(validation_with_hint(
                "--crl-url/--ocsp-url/--ca-issuer-url/--policy-oid/--custom-extension",
                "these extensions are not supported in CSR requests",
                "Specify them when creating or issuing the certificate instead",
            ));
        }
        if self.path_len.is_some() && !self.ca {
            return Err(validation_with_hint(
                "--path-len",
                "requires --ca",
                "Add --ca or remove --path-len",
            ));
        }
        Ok(())
    }
}

#[derive(Args, Debug, Clone, Default)]
pub struct CertValidityArgs {
    /// Validity duration in days (default: 365)
    #[arg(long = "days")]
    pub days: Option<u32>,
    /// Start date/time (YYYY-MM-DD or RFC3339)
    #[arg(long = "not-before")]
    pub not_before: Option<String>,
    /// End date/time (YYYY-MM-DD or RFC3339); mutually exclusive with --days
    #[arg(long = "not-after")]
    pub not_after: Option<String>,
}

impl CertValidityArgs {
    pub fn validate(&self) -> Result<()> {
        crate::cert::build_validity(
            self.days,
            self.not_before.as_deref(),
            self.not_after.as_deref(),
        )
        .map_err(|e| {
            validation_with_hint(
                "--days/--not-before/--not-after",
                e.to_string(),
                "Use YYYY-MM-DD or RFC3339 dates, a positive --days value, and do not combine --days with --not-after",
            )
        })?;
        Ok(())
    }
}

#[derive(Args, Debug, Clone, Default)]
pub struct CertSerialSigArgs {
    /// Certificate serial number in hexadecimal (default: random 128-bit)
    #[arg(long = "serial")]
    pub serial: Option<String>,
    /// Signature hash algorithm (sha256, sha384, sha512)
    #[arg(long = "signature-hash", value_enum)]
    pub signature_hash: Option<SignatureHashArg>,
}

impl CertSerialSigArgs {
    pub fn validate(&self) -> Result<()> {
        if let Some(serial) = &self.serial {
            crate::cert::validate_serial_hex(serial)
                .map_err(|e| validation("--serial", e.to_string()))?;
        }
        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct CertArgs {
    #[command(subcommand)]
    pub command: CertCommand,
}

#[derive(Subcommand, Debug)]
pub enum CertCommand {
    /// Generate, inspect or verify certificate signing requests
    Csr(CsrArgs),
    /// Create a self-signed certificate
    #[command(name = "self-signed")]
    SelfSigned(CertCreateArgs),
    /// Certificate authority operations
    Ca(CaArgs),
    /// Issue a certificate from a CSR signed by a CA
    Issue(IssueArgs),
    /// Inspect a certificate
    Inspect(CertInputArgs),
    /// Verify a certificate chain
    VerifyChain(CertVerifyChainArgs),
    /// Concatenate certificates into a PEM bundle
    Bundle(CertBundleArgs),
    /// Convert a certificate between PEM and DER
    Convert(CertConvertArgs),
}

#[derive(Args, Debug)]
pub struct CsrArgs {
    #[command(subcommand)]
    pub command: CsrCommand,
}

#[derive(Subcommand, Debug)]
pub enum CsrCommand {
    /// Generate a CSR from an existing private key
    Generate(CsrGenerateArgs),
    /// Inspect a CSR
    Inspect(CertInputArgs),
    /// Verify a CSR signature
    Verify(CertInputArgs),
}

#[derive(Args, Debug)]
pub struct CaArgs {
    #[command(subcommand)]
    pub command: CaCommand,
}

#[derive(Subcommand, Debug)]
pub enum CaCommand {
    /// Create a self-signed root or standalone CA certificate
    Create(CertCreateArgs),
}

#[derive(Args, Debug)]
pub struct CsrGenerateArgs {
    /// Private key container (RSA, ECDSA or Ed25519)
    #[arg(long = "private-key")]
    pub private_key: String,
    /// Output CSR file
    #[arg(short = 'o', long = "output")]
    pub output: String,
    /// Output format
    #[arg(long = "format", value_enum, default_value = "pem")]
    pub format: CertFormatArg,
    #[command(flatten)]
    pub key_password: KeyPasswordArgs,
    #[command(flatten)]
    pub subject: CertSubjectArgs,
    #[command(flatten)]
    pub san: CertSanArgs,
    #[command(flatten)]
    pub extensions: CertExtensionArgs,
    /// Signature hash algorithm (sha256, sha384, sha512)
    #[arg(long = "signature-hash", value_enum)]
    pub signature_hash: Option<SignatureHashArg>,
}

impl CsrGenerateArgs {
    pub fn validate(&self) -> Result<()> {
        self.key_password.validate_single()?;
        if self.subject.is_empty() && self.san.is_empty() {
            return Err(validation_with_hint(
                "--common-name",
                "at least one subject field or a SAN is required",
                "Provide --common-name and/or --san-dns/--san-ip/...",
            ));
        }
        self.extensions.validate_csr()?;
        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct CertInputArgs {
    /// Input PEM or DER file
    #[arg(short = 'i', long = "input")]
    pub input: String,
}

#[derive(Args, Debug)]
pub struct CertCreateArgs {
    /// Private key container (RSA, ECDSA or Ed25519)
    #[arg(long = "private-key")]
    pub private_key: String,
    /// Output certificate file
    #[arg(short = 'o', long = "output")]
    pub output: String,
    /// Output format
    #[arg(long = "format", value_enum, default_value = "pem")]
    pub format: CertFormatArg,
    #[command(flatten)]
    pub key_password: KeyPasswordArgs,
    #[command(flatten)]
    pub subject: CertSubjectArgs,
    #[command(flatten)]
    pub san: CertSanArgs,
    #[command(flatten)]
    pub extensions: CertExtensionArgs,
    #[command(flatten)]
    pub validity: CertValidityArgs,
    #[command(flatten)]
    pub serial_sig: CertSerialSigArgs,
}

impl CertCreateArgs {
    pub fn validate(&self, force_ca: bool) -> Result<()> {
        self.key_password.validate_single()?;
        if self.subject.is_empty() && self.san.is_empty() {
            return Err(validation_with_hint(
                "--common-name",
                "at least one subject field or a SAN is required",
                "Provide --common-name and/or --san-dns/--san-ip/...",
            ));
        }
        self.extensions.validate(force_ca)?;
        self.validity.validate()?;
        self.serial_sig.validate()?;
        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct IssueArgs {
    /// CSR file (PEM or DER)
    #[arg(long = "csr")]
    pub csr: String,
    /// CA certificate file (PEM or DER)
    #[arg(long = "ca-cert")]
    pub ca_cert: String,
    /// CA private key container
    #[arg(long = "ca-key")]
    pub ca_key: String,
    /// Output certificate file
    #[arg(short = 'o', long = "output")]
    pub output: String,
    /// Output format
    #[arg(long = "format", value_enum, default_value = "pem")]
    pub format: CertFormatArg,
    #[command(flatten)]
    pub key_password: KeyPasswordArgs,
    #[command(flatten)]
    pub add_sans: CertSanArgs,
    #[command(flatten)]
    pub extensions: CertExtensionArgs,
    #[command(flatten)]
    pub validity: CertValidityArgs,
    #[command(flatten)]
    pub serial_sig: CertSerialSigArgs,
}

impl IssueArgs {
    pub fn validate(&self) -> Result<()> {
        self.key_password.validate_single()?;
        self.extensions.validate(false)?;
        self.validity.validate()?;
        self.serial_sig.validate()?;
        Ok(())
    }
}

#[derive(Args, Debug)]
pub struct CertVerifyChainArgs {
    /// Leaf certificate file
    #[arg(long = "cert")]
    pub cert: String,
    /// Intermediate certificate file in chain order (repeatable)
    #[arg(long = "intermediate")]
    pub intermediate: Vec<String>,
    /// Root CA certificate file
    #[arg(long = "ca")]
    pub ca: String,
    /// Do not check certificate validity dates
    #[arg(long = "ignore-validity")]
    pub ignore_validity: bool,
}

#[derive(Args, Debug)]
pub struct CertBundleArgs {
    /// Leaf certificate file
    #[arg(long = "cert")]
    pub cert: String,
    /// Intermediate certificate file (repeatable)
    #[arg(long = "intermediate")]
    pub intermediate: Vec<String>,
    /// Root CA certificate file (optional)
    #[arg(long = "ca")]
    pub ca: Option<String>,
    /// Output PEM bundle file
    #[arg(short = 'o', long = "output")]
    pub output: String,
}

#[derive(Args, Debug)]
pub struct CertConvertArgs {
    /// Input certificate file (PEM or DER)
    #[arg(short = 'i', long = "input")]
    pub input: String,
    /// Output certificate file
    #[arg(short = 'o', long = "output")]
    pub output: String,
    /// Output format
    #[arg(long = "format", value_enum, default_value = "pem")]
    pub format: CertFormatArg,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_encrypt(args: &[&str]) -> EncryptArgs {
        let cli = Cli::try_parse_from(args).expect("arguments should parse");
        match cli.command {
            Some(Command::Encrypt(args)) => args,
            _ => panic!("expected encrypt command"),
        }
    }

    #[test]
    fn rejects_multiple_authentication_methods() {
        let args = parse_encrypt(&[
            "tems-crypt",
            "--console",
            "encrypt",
            "-i",
            "input",
            "-o",
            "output",
            "--password",
            "secret",
            "--key-file",
            "key.bin",
        ]);
        let error = args.validate().unwrap_err();
        assert!(matches!(error, crate::error::Error::Validation { .. }));
    }

    #[test]
    fn rejects_out_of_range_compression_level() {
        let args = parse_encrypt(&[
            "tems-crypt",
            "encrypt",
            "-i",
            "input",
            "-o",
            "output",
            "--password",
            "secret",
            "--compression",
            "zstd",
            "--compress-level",
            "20",
        ]);
        assert!(args.validate().is_err());
    }

    #[test]
    fn rejects_ed25519_as_encryption_algorithm() {
        let result = Cli::try_parse_from([
            "tems-crypt",
            "encrypt",
            "-i",
            "input",
            "-o",
            "output",
            "--asymmetric",
            "ed25519",
            "--recipient",
            "pub.pem",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_hash_conflicting_modes() {
        let cli = Cli::try_parse_from([
            "tems-crypt",
            "--console",
            "hash",
            "-i",
            "file.bin",
            "--algorithm",
            "blake3",
            "--algorithms",
            "blake3,sha256",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Hash(args)) => assert!(args.validate().is_err()),
            _ => panic!("expected hash command"),
        }
    }

    #[test]
    fn rejects_key_generate_conflicting_protection() {
        let cli = Cli::try_parse_from([
            "tems-crypt",
            "--console",
            "key",
            "generate",
            "--type",
            "aes-256",
            "--output",
            "key.bin",
            "--encrypt",
            "--no-encrypt",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Key(KeyArgs {
                command: KeyCommand::Generate(args),
            })) => assert!(args.validate().is_err()),
            _ => panic!("expected key generate command"),
        }
    }

    #[test]
    fn rejects_key_password_without_key_file() {
        let args = parse_encrypt(&[
            "tems-crypt",
            "--console",
            "encrypt",
            "-i",
            "input",
            "-o",
            "output",
            "--password",
            "secret",
            "--key-password",
            "key-secret",
        ]);
        assert!(args.validate().is_err());
    }

    #[test]
    fn rejects_multiple_key_password_sources() {
        let cli = Cli::try_parse_from([
            "tems-crypt",
            "--console",
            "encrypt",
            "-i",
            "input",
            "-o",
            "output",
            "--key-file",
            "key.bin",
            "--key-password",
            "secret",
            "--key-password-env",
            "KEY_PASSWORD",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Encrypt(args)) => assert!(args.validate().is_err()),
            _ => panic!("expected encrypt command"),
        }
    }

    #[test]
    fn rejects_recipient_encryption_combined_with_password() {
        let args = parse_encrypt(&[
            "tems-crypt",
            "--console",
            "encrypt",
            "-i",
            "input",
            "-o",
            "output",
            "--recipient",
            "alice.pub",
            "--password",
            "secret",
        ]);
        assert!(args.validate().is_err());
    }

    #[test]
    fn accepts_multiple_recipients_in_unified_mode() {
        let args = parse_encrypt(&[
            "tems-crypt",
            "--console",
            "encrypt",
            "-i",
            "input",
            "-o",
            "output",
            "--recipient",
            "alice.pub",
            "--recipient",
            "bob.pub",
            "--asymmetric",
            "x25519",
        ]);
        assert_eq!(args.recipient.len(), 2);
        assert!(args.validate().is_ok());
    }

    #[test]
    fn accepts_private_key_without_kyber_flag_and_rejects_legacy_mix() {
        let cli = Cli::try_parse_from([
            "tems-crypt",
            "--console",
            "decrypt",
            "-i",
            "input.tcrypt",
            "-o",
            "output",
            "--private-key",
            "alice.priv",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Decrypt(args)) => assert!(args.validate().is_ok()),
            _ => panic!("expected decrypt command"),
        }

        let cli = Cli::try_parse_from([
            "tems-crypt",
            "--console",
            "decrypt",
            "-i",
            "input.tcrypt",
            "-o",
            "output",
            "--kyber-hybrid",
            "--private-key",
            "alice.priv",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Decrypt(args)) => assert!(args.validate().is_err()),
            _ => panic!("expected decrypt command"),
        }
    }

    #[test]
    fn hash_rejects_raw_multi_and_check_with_non_text_format() {
        let cli = Cli::try_parse_from([
            "tems-crypt",
            "--console",
            "hash",
            "-i",
            "file.bin",
            "--algorithms",
            "blake3,sha256",
            "--format",
            "raw",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Hash(args)) => assert!(args.validate().is_err()),
            _ => panic!("expected hash command"),
        }

        let cli = Cli::try_parse_from([
            "tems-crypt",
            "--console",
            "hash",
            "-i",
            "file.bin",
            "--algorithm",
            "sha256",
            "--format",
            "json",
            "--check",
            "abcd",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Hash(args)) => assert!(args.validate().is_err()),
            _ => panic!("expected hash command"),
        }
    }

    #[test]
    fn hash_rejects_zero_pbkdf2_iterations() {
        let cli = Cli::try_parse_from([
            "tems-crypt",
            "--console",
            "hash",
            "--stdin",
            "--algorithm",
            "pbkdf2-sha256",
            "--iterations",
            "0",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Hash(args)) => assert!(args.validate().is_err()),
            _ => panic!("expected hash command"),
        }
    }

    #[test]
    fn verify_rejects_multiple_authentication_methods() {
        let cli = Cli::try_parse_from([
            "tems-crypt",
            "--console",
            "verify",
            "-i",
            "file.tcrypt",
            "--password",
            "secret",
            "--private-key",
            "key.priv",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Verify(args)) => assert!(args.validate().is_err()),
            _ => panic!("expected verify command"),
        }
    }

    #[test]
    fn rejects_key_generate_encrypt_without_password_source() {
        let cli = Cli::try_parse_from([
            "tems-crypt",
            "--console",
            "key",
            "generate",
            "--type",
            "aes-256",
            "--output",
            "key.bin",
            "--encrypt",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Key(KeyArgs {
                command: KeyCommand::Generate(args),
            })) => assert!(args.validate().is_err()),
            _ => panic!("expected key generate command"),
        }
    }
}
