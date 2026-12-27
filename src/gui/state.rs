use crate::crypto::BenchmarkResult;

pub const SYMMETRIC_ALGOS: &[&str] = &["aes-256-gcm", "chacha20"];
pub const COMPRESSIONS: &[&str] = &["none", "gz", "zstd", "xz"];
pub const KDFS: &[&str] = &["argon2", "pbkdf2"];
pub const INTEGRITIES: &[&str] = &["blake3", "sha256", "sha3-256", "sha3-512", "xxh3", "none"];
pub const HASH_ALGOS: &[&str] = &[
    "blake3",
    "sha256",
    "sha3-256",
    "sha3-512",
    "xxh3",
    "pbkdf2-sha256",
];
pub const HASH_FORMATS: &[&str] = &["hex", "base64", "raw", "json"];
pub const KEY_TYPES: &[&str] = &[
    "aes-128",
    "aes-256",
    "chacha20",
    "x25519",
    "ed25519",
    "rsa-2048",
    "rsa-3072",
    "rsa-4096",
    "ecdsa-p256",
    "ecdsa-p384",
    "kyber-768",
];
pub const KEY_FORMATS: &[&str] = &["raw", "pem", "hex", "base64"];
pub const FINGERPRINT_ALGOS: &[&str] = &["blake3", "sha256"];
pub const CERT_FORMATS: &[&str] = &["pem", "der"];
pub const SIG_HASHES: &[&str] = &["auto", "sha256", "sha384", "sha512"];
pub const CERT_KEY_USAGES: &[&str] = &[
    "digital-signature",
    "content-commitment",
    "key-encipherment",
    "data-encipherment",
    "key-agreement",
    "key-cert-sign",
    "crl-sign",
    "encipher-only",
    "decipher-only",
];
pub const CERT_EKUS: &[&str] = &[
    "any",
    "server-auth",
    "client-auth",
    "code-signing",
    "email-protection",
    "time-stamping",
    "ocsp-signing",
];
pub const BENCH_ALGOS: &[&str] = &[
    "aes-256-gcm",
    "chacha20",
    "blake3",
    "sha256",
    "sha3-256",
    "sha3-512",
    "xxh3",
    "kyber-768",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    Password,
    PasswordFile,
    PasswordEnv,
    KeyFile,
    Recipients,
}

impl AuthMethod {
    pub fn label(self) -> &'static str {
        match self {
            AuthMethod::Password => "Password",
            AuthMethod::PasswordFile => "Password file",
            AuthMethod::PasswordEnv => "Environment variable",
            AuthMethod::KeyFile => "Key file",
            AuthMethod::Recipients => "Recipients (asymmetric / Kyber)",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VerifyAuthMethod {
    Password,
    PasswordFile,
    PasswordEnv,
    KeyFile,
    PrivateKey,
}

impl VerifyAuthMethod {
    pub fn label(self) -> &'static str {
        match self {
            VerifyAuthMethod::Password => "Password",
            VerifyAuthMethod::PasswordFile => "Password file",
            VerifyAuthMethod::PasswordEnv => "Environment variable",
            VerifyAuthMethod::KeyFile => "Key file",
            VerifyAuthMethod::PrivateKey => "Asymmetric private key",
        }
    }
}

#[derive(Clone)]
pub struct EncryptState {
    pub input: String,
    pub output: String,
    pub auth_method: AuthMethod,
    pub password: String,
    pub password_file: String,
    pub password_env: String,
    pub key_file: String,
    pub key_password: String,
    pub recipients: String,
    pub asymmetric_filter: String,
    pub kyber_hybrid: bool,
    pub symmetric: String,
    pub compression: String,
    pub compress_level: u32,
    pub kdf: String,
    pub kdf_params: String,
    pub integrity: String,
    pub preserve_mode: bool,
    pub preserve_timestamps: bool,
    pub remove_original: bool,
    pub include_hidden: bool,
    pub recursive: bool,
}

impl Default for EncryptState {
    fn default() -> Self {
        Self {
            input: String::new(),
            output: String::new(),
            auth_method: AuthMethod::Password,
            password: String::new(),
            password_file: String::new(),
            password_env: String::new(),
            key_file: String::new(),
            key_password: String::new(),
            recipients: String::new(),
            asymmetric_filter: "auto".to_string(),
            kyber_hybrid: false,
            symmetric: "aes-256-gcm".to_string(),
            compression: "none".to_string(),
            compress_level: 6,
            kdf: "argon2".to_string(),
            kdf_params: String::new(),
            integrity: "blake3".to_string(),
            preserve_mode: false,
            preserve_timestamps: false,
            remove_original: false,
            include_hidden: false,
            recursive: false,
        }
    }
}

#[derive(Clone)]
pub struct DecryptState {
    pub input: String,
    pub output: String,
    pub auth_method: VerifyAuthMethod,
    pub password: String,
    pub password_file: String,
    pub password_env: String,
    pub key_file: String,
    pub key_password: String,
    pub private_key: String,
    pub no_decompress: bool,
    pub verify_integrity: bool,
    pub restore_mode: bool,
    pub restore_timestamps: bool,
    pub remove_encrypted: bool,
    pub no_clobber: bool,
    pub include_hidden: bool,
}

impl Default for DecryptState {
    fn default() -> Self {
        Self {
            input: String::new(),
            output: String::new(),
            auth_method: VerifyAuthMethod::Password,
            password: String::new(),
            password_file: String::new(),
            password_env: String::new(),
            key_file: String::new(),
            key_password: String::new(),
            private_key: String::new(),
            no_decompress: false,
            verify_integrity: true,
            restore_mode: false,
            restore_timestamps: false,
            remove_encrypted: false,
            no_clobber: false,
            include_hidden: false,
        }
    }
}

#[derive(Clone)]
pub struct HashState {
    pub input: String,
    pub use_text: bool,
    pub text_data: String,
    pub recursive: bool,
    pub include_hidden: bool,
    pub algorithms: Vec<String>,
    pub output: String,
    pub format: String,
    pub salt: String,
    pub salt_file: String,
    pub iterations: String,
    pub check: String,
}

impl Default for HashState {
    fn default() -> Self {
        Self {
            input: String::new(),
            use_text: false,
            text_data: String::new(),
            recursive: false,
            include_hidden: false,
            algorithms: vec!["blake3".to_string()],
            output: String::new(),
            format: "hex".to_string(),
            salt: String::new(),
            salt_file: String::new(),
            iterations: String::new(),
            check: String::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KeyTab {
    Generate,
    Info,
    Fingerprint,
    Convert,
}

#[derive(Clone)]
pub struct KeyGenerateState {
    pub key_type: String,
    pub output: String,
    pub public: String,
    pub format: String,
    pub seed: String,
    pub protect: bool,
    pub key_password: String,
    pub permissions: String,
}

impl Default for KeyGenerateState {
    fn default() -> Self {
        Self {
            key_type: "aes-256".to_string(),
            output: String::new(),
            public: String::new(),
            format: "raw".to_string(),
            seed: String::new(),
            protect: false,
            key_password: String::new(),
            permissions: String::new(),
        }
    }
}

#[derive(Clone, Default)]
pub struct KeyState {
    pub tab: Option<KeyTab>,
    pub generate: KeyGenerateState,
    pub info_key_file: String,
    pub info_verbose: bool,
    pub fingerprint_key_file: String,
    pub fingerprint_algorithm: String,
    pub fingerprint_password: String,
    pub convert_input: String,
    pub convert_output: String,
    pub convert_from: String,
    pub convert_to: String,
}

impl KeyState {
    pub fn new() -> Self {
        Self {
            tab: Some(KeyTab::Generate),
            generate: KeyGenerateState::default(),
            info_key_file: String::new(),
            info_verbose: false,
            fingerprint_key_file: String::new(),
            fingerprint_algorithm: "blake3".to_string(),
            fingerprint_password: String::new(),
            convert_input: String::new(),
            convert_output: String::new(),
            convert_from: "raw".to_string(),
            convert_to: "pem".to_string(),
        }
    }
}

#[derive(Clone, Default)]
pub struct InfoState {
    pub input: String,
    pub verbose: bool,
}

#[derive(Clone)]
pub struct VerifyState {
    pub input: String,
    pub auth_method: VerifyAuthMethod,
    pub password: String,
    pub password_file: String,
    pub password_env: String,
    pub key_file: String,
    pub key_password: String,
    pub private_key: String,
}

impl Default for VerifyState {
    fn default() -> Self {
        Self {
            input: String::new(),
            auth_method: VerifyAuthMethod::Password,
            password: String::new(),
            password_file: String::new(),
            password_env: String::new(),
            key_file: String::new(),
            key_password: String::new(),
            private_key: String::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SignatureTab {
    Sign,
    Verify,
}

#[derive(Clone)]
pub struct SignatureState {
    pub tab: SignatureTab,
    pub sign_input: String,
    pub sign_private_key: String,
    pub sign_output: String,
    pub sign_key_password: String,
    pub verify_input: String,
    pub verify_signature: String,
    pub verify_public_key: String,
}

impl Default for SignatureState {
    fn default() -> Self {
        Self {
            tab: SignatureTab::Sign,
            sign_input: String::new(),
            sign_private_key: String::new(),
            sign_output: String::new(),
            sign_key_password: String::new(),
            verify_input: String::new(),
            verify_signature: String::new(),
            verify_public_key: String::new(),
        }
    }
}

#[derive(Clone, Default)]
pub struct SubjectFields {
    pub common_name: String,
    pub organization: String,
    pub organizational_unit: String,
    pub country: String,
    pub state: String,
    pub locality: String,
    pub email: String,
}

#[derive(Clone, Default)]
pub struct SanFields {
    pub dns: String,
    pub ip: String,
    pub uri: String,
    pub email: String,
}

#[derive(Clone)]
pub struct ExtensionFields {
    pub key_usage: Vec<String>,
    pub extended_key_usage: Vec<String>,
    pub ca: bool,
    pub path_len: String,
    pub crl_url: String,
    pub ocsp_url: String,
    pub ca_issuer_url: String,
    pub policy_oid: String,
    pub custom_extension: String,
}

impl Default for ExtensionFields {
    fn default() -> Self {
        Self {
            key_usage: Vec::new(),
            extended_key_usage: Vec::new(),
            ca: false,
            path_len: String::new(),
            crl_url: String::new(),
            ocsp_url: String::new(),
            ca_issuer_url: String::new(),
            policy_oid: String::new(),
            custom_extension: String::new(),
        }
    }
}

#[derive(Clone)]
pub struct ValidityFields {
    pub days: String,
    pub not_before: String,
    pub not_after: String,
    pub serial: String,
    pub signature_hash: String,
}

impl Default for ValidityFields {
    fn default() -> Self {
        Self {
            days: "365".to_string(),
            not_before: String::new(),
            not_after: String::new(),
            serial: String::new(),
            signature_hash: "auto".to_string(),
        }
    }
}

#[derive(Clone)]
pub struct CertCreateState {
    pub private_key: String,
    pub output: String,
    pub format: String,
    pub key_password: String,
    pub subject: SubjectFields,
    pub san: SanFields,
    pub extensions: ExtensionFields,
    pub validity: ValidityFields,
}

impl Default for CertCreateState {
    fn default() -> Self {
        Self {
            private_key: String::new(),
            output: String::new(),
            format: "pem".to_string(),
            key_password: String::new(),
            subject: SubjectFields::default(),
            san: SanFields::default(),
            extensions: ExtensionFields::default(),
            validity: ValidityFields::default(),
        }
    }
}

#[derive(Clone)]
pub struct CsrGenerateState {
    pub private_key: String,
    pub output: String,
    pub format: String,
    pub key_password: String,
    pub subject: SubjectFields,
    pub san: SanFields,
    pub extensions: ExtensionFields,
    pub signature_hash: String,
}

impl Default for CsrGenerateState {
    fn default() -> Self {
        Self {
            private_key: String::new(),
            output: String::new(),
            format: "pem".to_string(),
            key_password: String::new(),
            subject: SubjectFields::default(),
            san: SanFields::default(),
            extensions: ExtensionFields::default(),
            signature_hash: "auto".to_string(),
        }
    }
}

#[derive(Clone)]
pub struct IssueState {
    pub csr: String,
    pub ca_cert: String,
    pub ca_key: String,
    pub output: String,
    pub format: String,
    pub key_password: String,
    pub add_san: SanFields,
    pub extensions: ExtensionFields,
    pub validity: ValidityFields,
}

impl Default for IssueState {
    fn default() -> Self {
        Self {
            csr: String::new(),
            ca_cert: String::new(),
            ca_key: String::new(),
            output: String::new(),
            format: "pem".to_string(),
            key_password: String::new(),
            add_san: SanFields::default(),
            extensions: ExtensionFields::default(),
            validity: ValidityFields::default(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CertTab {
    CsrGenerate,
    CsrInspect,
    CsrVerify,
    SelfSigned,
    CaCreate,
    Issue,
    Inspect,
    VerifyChain,
    Bundle,
    Convert,
}

#[derive(Clone)]
pub struct CertState {
    pub tab: CertTab,
    pub csr_generate: CsrGenerateState,
    pub input_path: String,
    pub self_signed: CertCreateState,
    pub ca_create: CertCreateState,
    pub issue: IssueState,
    pub inspect_path: String,
    pub verify_chain_cert: String,
    pub verify_chain_intermediates: String,
    pub verify_chain_ca: String,
    pub verify_chain_ignore_validity: bool,
    pub bundle_cert: String,
    pub bundle_intermediates: String,
    pub bundle_ca: String,
    pub bundle_output: String,
    pub convert_input: String,
    pub convert_output: String,
    pub convert_format: String,
}

impl Default for CertState {
    fn default() -> Self {
        Self {
            tab: CertTab::CsrGenerate,
            csr_generate: CsrGenerateState::default(),
            input_path: String::new(),
            self_signed: CertCreateState::default(),
            ca_create: CertCreateState::default(),
            issue: IssueState::default(),
            inspect_path: String::new(),
            verify_chain_cert: String::new(),
            verify_chain_intermediates: String::new(),
            verify_chain_ca: String::new(),
            verify_chain_ignore_validity: false,
            bundle_cert: String::new(),
            bundle_intermediates: String::new(),
            bundle_ca: String::new(),
            bundle_output: String::new(),
            convert_input: String::new(),
            convert_output: String::new(),
            convert_format: "pem".to_string(),
        }
    }
}

#[derive(Clone)]
pub struct BenchmarkState {
    pub algorithms: Vec<String>,
    pub data_size: String,
    pub results: Option<Vec<BenchmarkResult>>,
}

impl Default for BenchmarkState {
    fn default() -> Self {
        Self {
            algorithms: BENCH_ALGOS.iter().map(|s| s.to_string()).collect(),
            data_size: "104857600".to_string(),
            results: None,
        }
    }
}
