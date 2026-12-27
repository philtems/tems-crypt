use std::env;
use std::fs;
use std::io::Cursor;
use std::path::Path;

use crate::error::{Error, Result};
use crate::gui::state::*;
use crate::keyfile::KeyType;
use crate::{cert, crypto, hashing, header, key, signature};

pub struct TaskResult {
    pub text: String,
    pub benchmark: Option<Vec<crypto::BenchmarkResult>>,
}

impl TaskResult {
    fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            benchmark: None,
        }
    }
}

fn split_lines(value: &str) -> Vec<String> {
    value
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .map(|line| line.to_string())
        .collect()
}

fn optional_string(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn parse_optional_u32(value: &str, field: &str) -> Result<Option<u32>> {
    match optional_string(value) {
        None => Ok(None),
        Some(value) => value.parse::<u32>().map(Some).map_err(|_| {
            Error::InvalidParams(format!("{field} must be a positive integer"))
        }),
    }
}

fn parse_optional_u8(value: &str, field: &str) -> Result<Option<u8>> {
    match optional_string(value) {
        None => Ok(None),
        Some(value) => value.parse::<u8>().map(Some).map_err(|_| {
            Error::InvalidParams(format!("{field} must be an integer between 0 and 255"))
        }),
    }
}

fn resolve_key_password(password: &str) -> Option<&str> {
    if password.is_empty() {
        None
    } else {
        Some(password)
    }
}

fn parse_san_fields(san: &SanFields) -> Vec<cert::SanOption> {
    let mut out = Vec::new();
    for value in split_lines(&san.dns) {
        out.push(cert::SanOption::Dns(value));
    }
    for value in split_lines(&san.ip) {
        out.push(cert::SanOption::Ip(value));
    }
    for value in split_lines(&san.uri) {
        out.push(cert::SanOption::Uri(value));
    }
    for value in split_lines(&san.email) {
        out.push(cert::SanOption::Email(value));
    }
    out
}

fn parse_subject_fields(subject: &SubjectFields) -> cert::SubjectOptions {
    cert::SubjectOptions {
        common_name: optional_string(&subject.common_name).map(str::to_string),
        organization: optional_string(&subject.organization).map(str::to_string),
        organizational_unit: optional_string(&subject.organizational_unit).map(str::to_string),
        country: optional_string(&subject.country).map(str::to_string),
        state: optional_string(&subject.state).map(str::to_string),
        locality: optional_string(&subject.locality).map(str::to_string),
        email: optional_string(&subject.email).map(str::to_string),
    }
}

fn parse_key_usages(values: &[String]) -> Result<Vec<cert::KeyUsageOption>> {
    values
        .iter()
        .map(|value| cert::KeyUsageOption::from_name(value))
        .collect()
}

fn parse_extended_key_usages(values: &[String]) -> Result<Vec<cert::ExtendedKeyUsageOption>> {
    values
        .iter()
        .map(|value| cert::ExtendedKeyUsageOption::from_name(value))
        .collect()
}

fn parse_custom_extensions(values: &str) -> Result<Vec<cert::CustomExtensionOption>> {
    split_lines(values)
        .iter()
        .map(|spec| cert::parse_custom_extension_spec(spec))
        .collect()
}

fn parse_certificate_options(
    subject: &SubjectFields,
    san: &SanFields,
    ext: &ExtensionFields,
    force_ca: bool,
) -> Result<cert::CertificateOptions> {
    let path_len = parse_optional_u8(&ext.path_len, "CA path length")?;
    if path_len.is_some() && !(ext.ca || force_ca) {
        return Err(Error::InvalidParams(
            "CA path length requires checking \"Certificate authority (CA)\""
                .to_string(),
        ));
    }
    for oid in split_lines(&ext.policy_oid) {
        cert::validate_oid(&oid)?;
    }
    Ok(cert::CertificateOptions {
        subject: parse_subject_fields(subject),
        sans: parse_san_fields(san),
        key_usages: parse_key_usages(&ext.key_usage)?,
        extended_key_usages: parse_extended_key_usages(&ext.extended_key_usage)?,
        is_ca: ext.ca || force_ca,
        path_len,
        crl_urls: split_lines(&ext.crl_url),
        ocsp_url: optional_string(&ext.ocsp_url).map(str::to_string),
        ca_issuer_url: optional_string(&ext.ca_issuer_url).map(str::to_string),
        policy_oids: split_lines(&ext.policy_oid),
        custom_extensions: parse_custom_extensions(&ext.custom_extension)?,
    })
}

fn parse_issue_options(san: &SanFields, ext: &ExtensionFields) -> Result<cert::IssueOptions> {
    let path_len = parse_optional_u8(&ext.path_len, "CA path length")?;
    if path_len.is_some() && !ext.ca {
        return Err(Error::InvalidParams(
            "CA path length requires checking \"Certificate authority (CA)\""
                .to_string(),
        ));
    }
    for oid in split_lines(&ext.policy_oid) {
        cert::validate_oid(&oid)?;
    }
    Ok(cert::IssueOptions {
        add_sans: parse_san_fields(san),
        key_usages: parse_key_usages(&ext.key_usage)?,
        extended_key_usages: parse_extended_key_usages(&ext.extended_key_usage)?,
        is_ca: ext.ca,
        path_len,
        crl_urls: split_lines(&ext.crl_url),
        ocsp_url: optional_string(&ext.ocsp_url).map(str::to_string),
        ca_issuer_url: optional_string(&ext.ca_issuer_url).map(str::to_string),
        policy_oids: split_lines(&ext.policy_oid),
        custom_extensions: parse_custom_extensions(&ext.custom_extension)?,
    })
}

fn parse_validity(validity: &ValidityFields) -> Result<cert::Validity> {
    let days = parse_optional_u32(&validity.days, "Validity duration in days")?;
    cert::build_validity(
        days,
        optional_string(&validity.not_before),
        optional_string(&validity.not_after),
    )
}

fn parse_signature_hash(value: &str) -> Result<Option<cert::SignatureHash>> {
    match optional_string(value) {
        None | Some("auto") => Ok(None),
        Some(value) => Ok(Some(cert::SignatureHash::from_name(value)?)),
    }
}

fn parse_cert_format(value: &str) -> Result<cert::CertFormat> {
    cert::CertFormat::from_name(value.trim())
}

fn read_file(path: &str, label: &str) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| Error::InvalidParams(format!("Unable to read {label} '{path}': {e}")))
}

fn validate_compression_level(compression: &str, level: u32) -> Result<()> {
    match compression {
        "none" => Ok(()),
        "gz" | "xz" if (1..=9).contains(&level) => Ok(()),
        "gz" | "xz" => Err(Error::InvalidParams(
            "Compression level must be between 1 and 9 for gz/xz".to_string(),
        )),
        "zstd" if (1..=19).contains(&level) => Ok(()),
        "zstd" => Err(Error::InvalidParams(
            "Compression level must be between 1 and 19 for zstd".to_string(),
        )),
        other => Err(Error::InvalidParams(format!(
            "Unknown compression algorithm: {other}"
        ))),
    }
}

fn is_asymmetric_private_type(key_type: KeyType) -> bool {
    matches!(
        key_type,
        KeyType::X25519 | KeyType::Rsa2048 | KeyType::Rsa4096 | KeyType::Kyber768
    )
}

pub fn encrypt_task(state: EncryptState) -> Result<TaskResult> {
    if state.input.trim().is_empty() {
        return Err(Error::InvalidParams("Input is required".to_string()));
    }
    if state.output.trim().is_empty() {
        return Err(Error::InvalidParams("Output is required".to_string()));
    }
    validate_compression_level(&state.compression, state.compress_level)?;
    let input_path = Path::new(&state.input);
    let input_is_dir = input_path.is_dir();
    if input_is_dir && !state.recursive {
        return Err(Error::InvalidParams(
            "Input is a directory: check \"Recursive\"".to_string(),
        ));
    }

    let mut recipient_keys: Vec<crypto::RecipientPublicKey> = Vec::new();
    let key_material;
    let auth_type;

    match state.auth_method {
        AuthMethod::Recipients => {
            let paths = split_lines(&state.recipients);
            if paths.is_empty() {
                return Err(Error::InvalidParams(
                    "Provide at least one recipient public key file (one per line)"
                        .to_string(),
                ));
            }
            let mut has_kyber = false;
            for path in paths {
                let (key_type, public_key) = key::load_public_key_material(&path)?;
                if key_type == KeyType::Ed25519 {
                    return Err(Error::InvalidParams(format!(
                        "Recipient '{path}' is an Ed25519 key: reserved for signatures, not encryption"
                    )));
                }
                if matches!(
                    key_type,
                    KeyType::Aes128 | KeyType::Aes256 | KeyType::Chacha20
                ) {
                    return Err(Error::InvalidParams(format!(
                        "Recipient '{path}' is a symmetric key"
                    )));
                }
                if state.asymmetric_filter != "auto"
                    && key_type.as_str() != state.asymmetric_filter
                {
                    return Err(Error::InvalidParams(format!(
                        "Recipient '{path}' has type {}, but the filter requires {}",
                        key_type.as_str(),
                        state.asymmetric_filter
                    )));
                }
                if key_type == KeyType::Kyber768 {
                    has_kyber = true;
                }
                recipient_keys.push(crypto::RecipientPublicKey {
                    key_type,
                    public_key,
                });
            }
            if state.kyber_hybrid && !has_kyber {
                return Err(Error::InvalidParams(
                    "The \"Hybrid Kyber\" marker requires at least one Kyber-768 recipient"
                        .to_string(),
                ));
            }
            if state.compress_level != 0 && state.compression == "none" {
                // level ignored by core for none; keep default value harmless.
            }
            key_material = Vec::new();
            auth_type = header::AuthType::None;
        }
        AuthMethod::Password => {
            if state.password.is_empty() {
                return Err(Error::InvalidParams(
                    "Password is required".to_string(),
                ));
            }
            key_material = state.password.clone().into_bytes();
            auth_type = header::AuthType::Password;
        }
        AuthMethod::PasswordFile => {
            if state.password_file.trim().is_empty() {
                return Err(Error::InvalidParams(
                    "Provide the password file".to_string(),
                ));
            }
            key_material = read_file(state.password_file.trim(), "password file")?;
            auth_type = header::AuthType::Password;
        }
        AuthMethod::PasswordEnv => {
            if state.password_env.trim().is_empty() {
                return Err(Error::InvalidParams(
                    "Provide the environment variable name".to_string(),
                ));
            }
            let value = env::var(state.password_env.trim()).map_err(|e| {
                Error::InvalidParams(format!("Environment variable: {e}"))
            })?;
            key_material = value.into_bytes();
            auth_type = header::AuthType::Password;
        }
        AuthMethod::KeyFile => {
            if state.key_file.trim().is_empty() {
                return Err(Error::InvalidParams(
                    "Provide the key file".to_string(),
                ));
            }
            if optional_string(&state.kdf_params).is_some() {
                return Err(Error::InvalidParams(
                    "KDF parameters do not apply to key file mode".to_string(),
                ));
            }
            key_material = key::load_key_material(
                state.key_file.trim(),
                resolve_key_password(&state.key_password),
            )?;
            auth_type = header::AuthType::KeyFile;
        }
    }

    let kdf = state.kdf.as_str();
    let kdf_params = optional_string(&state.kdf_params);
    let recipients_mode = state.auth_method == AuthMethod::Recipients;

    let encrypt_one = |source: &Path, destination: &Path| -> Result<()> {
        let source_str = source
            .to_str()
            .ok_or_else(|| Error::InvalidParams("Invalid source path".to_string()))?;
        let destination_str = destination
            .to_str()
            .ok_or_else(|| Error::InvalidParams("Invalid output path".to_string()))?;
        if let Some(parent) = destination.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if recipients_mode {
            crypto::encrypt_file_for_recipients(
                source_str,
                destination_str,
                &recipient_keys,
                &state.symmetric,
                &state.compression,
                state.compress_level,
                &state.integrity,
                state.preserve_mode,
                state.preserve_timestamps,
                false,
            )?;
        } else {
            crypto::encrypt_file(
                source_str,
                destination_str,
                &key_material,
                auth_type,
                &state.symmetric,
                None,
                None,
                &state.compression,
                state.compress_level,
                kdf,
                kdf_params,
                &state.integrity,
                state.preserve_mode,
                state.preserve_timestamps,
                false,
            )?;
        }
        if state.remove_original {
            fs::remove_file(source)?;
        }
        Ok(())
    };

    if input_is_dir {
        fs::create_dir_all(&state.output)?;
        let walker = walkdir::WalkDir::new(input_path).follow_links(false);
        let mut count = 0usize;
        let mut errors = Vec::new();
        for entry in walker {
            let entry = entry.map_err(|e| Error::InvalidParams(format!("Directory walk: {e}")))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if !state.include_hidden {
                if let Some(name) = path.file_name() {
                    if name.to_string_lossy().starts_with('.') {
                        continue;
                    }
                }
            }
            let rel = path
                .strip_prefix(input_path)
                .map_err(|e| Error::InvalidParams(format!("Relative path: {e}")))?;
            let destination = Path::new(&state.output)
                .join(rel)
                .with_extension("tcrypt");
            match encrypt_one(path, &destination) {
                Ok(()) => count += 1,
                Err(error) => errors.push(format!("{}: {error}", path.display())),
            }
        }
        if !errors.is_empty() {
            return Err(Error::InvalidParams(format!(
                "Encryption completed with {} error(s) ({} succeeded): {}",
                errors.len(),
                count,
                errors.join(" | ")
            )));
        }
        Ok(TaskResult::text(format!(
            "Directory encryption completed: {} file(s) -> {}",
            count, state.output
        )))
    } else {
        encrypt_one(input_path, Path::new(&state.output))?;
        Ok(TaskResult::text(format!(
            "Encryption completed: {} -> {}",
            state.input, state.output
        )))
    }
}

pub fn decrypt_task(state: DecryptState) -> Result<TaskResult> {
    if state.input.trim().is_empty() {
        return Err(Error::InvalidParams("Input is required".to_string()));
    }
    if state.output.trim().is_empty() {
        return Err(Error::InvalidParams("Output is required".to_string()));
    }
    let input_path = Path::new(&state.input);
    let input_is_dir = input_path.is_dir();

    let mut symmetric_key: Option<Vec<u8>> = None;
    let mut private_key_info: Option<(KeyType, Vec<u8>)> = None;
    match state.auth_method {
        VerifyAuthMethod::Password => {
            if state.password.is_empty() {
                return Err(Error::InvalidParams(
                    "Password is required".to_string(),
                ));
            }
            symmetric_key = Some(state.password.clone().into_bytes());
        }
        VerifyAuthMethod::PasswordFile => {
            if state.password_file.trim().is_empty() {
                return Err(Error::InvalidParams(
                    "Provide the password file".to_string(),
                ));
            }
            symmetric_key = Some(read_file(
                state.password_file.trim(),
                "password file",
            )?);
        }
        VerifyAuthMethod::PasswordEnv => {
            if state.password_env.trim().is_empty() {
                return Err(Error::InvalidParams(
                    "Provide the environment variable name".to_string(),
                ));
            }
            let value = env::var(state.password_env.trim()).map_err(|e| {
                Error::InvalidParams(format!("Environment variable: {e}"))
            })?;
            symmetric_key = Some(value.into_bytes());
        }
        VerifyAuthMethod::KeyFile => {
            if state.key_file.trim().is_empty() {
                return Err(Error::InvalidParams(
                    "Provide the key file".to_string(),
                ));
            }
            symmetric_key = Some(key::load_key_material(
                state.key_file.trim(),
                resolve_key_password(&state.key_password),
            )?);
        }
        VerifyAuthMethod::PrivateKey => {
            if state.private_key.trim().is_empty() {
                return Err(Error::InvalidParams(
                    "Provide the private key file".to_string(),
                ));
            }
            let (key_type, secret) = key::load_secret_key_material(
                state.private_key.trim(),
                resolve_key_password(&state.key_password),
            )?;
            if !is_asymmetric_private_type(key_type) {
                return Err(Error::InvalidParams(format!(
                    "Private key must be of type x25519, rsa-2048/4096 or kyber-768, not {}",
                    key_type.as_str()
                )));
            }
            private_key_info = Some((key_type, secret));
        }
    }

    let decrypt_one = |source: &Path, destination: &Path| -> Result<()> {
        let source_str = source
            .to_str()
            .ok_or_else(|| Error::InvalidParams("Invalid source path".to_string()))?;
        let destination_str = destination
            .to_str()
            .ok_or_else(|| Error::InvalidParams("Invalid output path".to_string()))?;
        if let Some(parent) = destination.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if let Some((key_type, secret)) = &private_key_info {
            crypto::decrypt_file_with_private_key(
                source_str,
                destination_str,
                *key_type,
                secret,
                state.no_decompress,
                state.verify_integrity,
                state.restore_mode,
                state.restore_timestamps,
                false,
            )?;
        } else {
            let key = symmetric_key.as_ref().ok_or_else(|| {
                Error::InvalidParams("Missing decryption key".to_string())
            })?;
            crypto::decrypt_file(
                source_str,
                destination_str,
                key,
                state.no_decompress,
                state.verify_integrity,
                state.restore_mode,
                state.restore_timestamps,
                false,
            )?;
        }
        Ok(())
    };

    if input_is_dir {
        fs::create_dir_all(&state.output)?;
        let walker = walkdir::WalkDir::new(input_path).follow_links(false);
        let mut count = 0usize;
        let mut skipped = 0usize;
        let mut errors = Vec::new();
        for entry in walker {
            let entry = entry
                .map_err(|e| Error::InvalidParams(format!("Directory walk: {e}")))?;
            let path = entry.path();
            if !path.is_file() || path.extension().map_or(true, |ext| ext != "tcrypt") {
                continue;
            }
            let rel = path
                .strip_prefix(input_path)
                .map_err(|e| Error::InvalidParams(format!("Relative path: {e}")))?;
            let destination = Path::new(&state.output)
                .join(rel)
                .with_extension("");
            if state.no_clobber && destination.exists() {
                skipped += 1;
                continue;
            }
            match decrypt_one(path, &destination) {
                Ok(()) => {
                    if state.remove_encrypted {
                        fs::remove_file(path)?;
                    }
                    count += 1;
                }
                Err(error) => errors.push(format!("{}: {error}", path.display())),
            }
        }
        if !errors.is_empty() {
            return Err(Error::InvalidParams(format!(
                "Decryption completed with {} error(s) ({} succeeded): {}",
                errors.len(),
                count,
                errors.join(" | ")
            )));
        }
        Ok(TaskResult::text(format!(
            "Directory decryption completed: {} file(s), {} skipped -> {}",
            count, skipped, state.output
        )))
    } else {
        if state.no_clobber && Path::new(&state.output).exists() {
            return Err(Error::InvalidParams(format!(
                "Output file already exists (no-clobber): {}",
                state.output
            )));
        }
        decrypt_one(input_path, Path::new(&state.output))?;
        if state.remove_encrypted {
            fs::remove_file(input_path)?;
        }
        Ok(TaskResult::text(format!(
            "Decryption completed: {} -> {}",
            state.input, state.output
        )))
    }
}

pub fn hash_task(state: HashState) -> Result<TaskResult> {
    if state.algorithms.is_empty() {
        return Err(Error::InvalidParams(
            "Select at least one hash algorithm".to_string(),
        ));
    }
    let format = state.format.as_str();
    let check = optional_string(&state.check);
    if check.is_some() && state.algorithms.len() != 1 {
        return Err(Error::InvalidParams(
            "Verification (expected hash) requires a single selected algorithm".to_string(),
        ));
    }
    if check.is_some() && !matches!(format, "hex" | "base64") {
        return Err(Error::InvalidParams(
            "Verification requires hex or base64 format".to_string(),
        ));
    }
    if format == "raw" && state.algorithms.len() > 1 {
        return Err(Error::InvalidParams(
            "Raw binary format requires a single algorithm".to_string(),
        ));
    }
    let iterations = parse_optional_u32(&state.iterations, "Iteration count")?;
    if iterations == Some(0) {
        return Err(Error::InvalidParams(
            "Iteration count must be greater than zero".to_string(),
        ));
    }
    if iterations.is_some() && !state.algorithms.iter().any(|a| a == "pbkdf2-sha256") {
        return Err(Error::InvalidParams(
            "Iteration count only applies to pbkdf2-sha256".to_string(),
        ));
    }
    if optional_string(&state.salt).is_some() && optional_string(&state.salt_file).is_some() {
        return Err(Error::InvalidParams(
            "Text salt and salt file are mutually exclusive".to_string(),
        ));
    }
    let salt_data = if let Some(salt) = optional_string(&state.salt) {
        salt.as_bytes().to_vec()
    } else if let Some(path) = optional_string(&state.salt_file) {
        read_file(path, "salt file")?
    } else {
        Vec::new()
    };
    let algorithms: Vec<&str> = state.algorithms.iter().map(String::as_str).collect();
    let output_path = optional_string(&state.output);
    let algorithms_len = algorithms.len();

    let format_and_store = |results: &[hashing::HashResult]| -> Result<String> {
        if let Some(expected) = check {
            hashing::verify_hash(&results[0].digest, expected, format)?;
            return Ok("✓ Hash verified successfully".to_string());
        }
        let output = if algorithms_len == 1 {
            hashing::format_single_result(&results[0], format)?
        } else {
            hashing::format_multiple_results(results, format)?
        };
        match output {
            hashing::HashOutput::Text(text) => {
                if let Some(path) = output_path {
                    fs::write(path, &text)?;
                    Ok(format!("Hash written to {}\n{}", path, text))
                } else {
                    Ok(text)
                }
            }
            hashing::HashOutput::Raw(bytes) => {
                let path = output_path.ok_or_else(|| {
                    Error::InvalidParams(
                        "Raw binary format requires an output file".to_string(),
                    )
                })?;
                fs::write(path, bytes)?;
                Ok(format!("Binary hash written to {}", path))
            }
        }
    };

    if state.use_text {
        let mut reader = Cursor::new(state.text_data.as_bytes());
        let results = hashing::hash_reader_streaming_results(
            &mut reader,
            &algorithms,
            &salt_data,
            iterations,
        )?;
        return Ok(TaskResult::text(format_and_store(&results)?));
    }

    if state.input.trim().is_empty() {
        return Err(Error::InvalidParams(
            "Provide an input file/folder or enable entered text".to_string(),
        ));
    }
    let input_path = Path::new(&state.input);
    if input_path.is_dir() {
        if !state.recursive {
            return Err(Error::InvalidParams(
                "Input is a directory: check \"Recursive\"".to_string(),
            ));
        }
        if format == "raw" {
            return Err(Error::InvalidParams(
                "Raw format cannot be used for a directory".to_string(),
            ));
        }
        if output_path.is_some() {
            return Err(Error::InvalidParams(
                "Output file cannot be used for a directory".to_string(),
            ));
        }
        if check.is_some() {
            return Err(Error::InvalidParams(
                "Verification cannot be used for a directory".to_string(),
            ));
        }
        let walker = walkdir::WalkDir::new(input_path).follow_links(false);
        let mut lines = Vec::new();
        for entry in walker {
            let entry = entry
                .map_err(|e| Error::InvalidParams(format!("Directory walk: {e}")))?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if !state.include_hidden {
                if let Some(name) = path.file_name() {
                    if name.to_string_lossy().starts_with('.') {
                        continue;
                    }
                }
            }
            let file = fs::File::open(path)?;
            let mut reader = std::io::BufReader::new(file);
            let results = hashing::hash_reader_streaming_results(
                &mut reader,
                &algorithms,
                &salt_data,
                iterations,
            )?;
            lines.push(format!("{}:", path.display()));
            for result in results {
                lines.push(format!(
                    "  {}: {}",
                    result.algorithm,
                    result.format_text(format)?
                ));
            }
        }
        return Ok(TaskResult::text(lines.join("\n")));
    }

    let file = fs::File::open(input_path)
        .map_err(|e| Error::InvalidParams(format!("Unable to open '{}': {e}", state.input)))?;
    let mut reader = std::io::BufReader::new(file);
    let results = hashing::hash_reader_streaming_results(
        &mut reader,
        &algorithms,
        &salt_data,
        iterations,
    )?;
    Ok(TaskResult::text(format_and_store(&results)?))
}

pub fn key_generate_task(state: KeyGenerateState) -> Result<TaskResult> {
    if state.output.trim().is_empty() {
        return Err(Error::InvalidParams(
            "Output file is required".to_string(),
        ));
    }
    let password = if state.protect {
        if state.key_password.is_empty() {
            return Err(Error::InvalidParams(
                "A password is required when protection is enabled".to_string(),
            ));
        }
        Some(state.key_password.clone())
    } else {
        None
    };
    let public = if state.public.trim().is_empty() {
        None
    } else {
        Some(state.public.trim())
    };
    let seed = optional_string(&state.seed);
    let permissions = optional_string(&state.permissions);
    key::generate_key(
        state.key_type.as_str(),
        state.output.trim(),
        public,
        state.format.as_str(),
        seed,
        password,
        !state.protect,
        permissions,
    )?;
    let info = key::format_key_info(state.output.trim(), true)?;
    Ok(TaskResult::text(format!(
        "Key generated: {}\n\n{}",
        state.output, info
    )))
}

pub fn key_info_task(path: String, verbose: bool) -> Result<TaskResult> {
    if path.trim().is_empty() {
        return Err(Error::InvalidParams(
            "Provide a key file".to_string(),
        ));
    }
    Ok(TaskResult::text(key::format_key_info(path.trim(), verbose)?))
}

pub fn key_fingerprint_task(
    path: String,
    algorithm: String,
    password: String,
) -> Result<TaskResult> {
    if path.trim().is_empty() {
        return Err(Error::InvalidParams(
            "Provide a key file".to_string(),
        ));
    }
    let fingerprint = key::calculate_fingerprint(
        path.trim(),
        algorithm.as_str(),
        resolve_key_password(&password),
    )?;
    Ok(TaskResult::text(format!(
        "Fingerprint ({}): {}",
        algorithm, fingerprint
    )))
}

pub fn key_convert_task(state: KeyState) -> Result<TaskResult> {
    if state.convert_input.trim().is_empty() || state.convert_output.trim().is_empty() {
        return Err(Error::InvalidParams(
            "Input and output files are required".to_string(),
        ));
    }
    key::convert_key(
        state.convert_input.trim(),
        state.convert_output.trim(),
        state.convert_from.as_str(),
        state.convert_to.as_str(),
    )?;
    Ok(TaskResult::text(format!(
        "Conversion completed: {} -> {}",
        state.convert_input, state.convert_output
    )))
}

pub fn info_task(state: InfoState) -> Result<TaskResult> {
    if state.input.trim().is_empty() {
        return Err(Error::InvalidParams(
            "Provide a .tcrypt file".to_string(),
        ));
    }
    Ok(TaskResult::text(header::format_file_info(
        state.input.trim(),
        state.verbose,
    )?))
}

pub fn verify_task(state: VerifyState) -> Result<TaskResult> {
    if state.input.trim().is_empty() {
        return Err(Error::InvalidParams(
            "Provide a .tcrypt file".to_string(),
        ));
    }
    match state.auth_method {
        VerifyAuthMethod::PrivateKey => {
            if state.private_key.trim().is_empty() {
                return Err(Error::InvalidParams(
                    "Provide the private key file".to_string(),
                ));
            }
            let (key_type, secret) = key::load_secret_key_material(
                state.private_key.trim(),
                resolve_key_password(&state.key_password),
            )?;
            if !is_asymmetric_private_type(key_type) {
                return Err(Error::InvalidParams(format!(
                    "Private key must be of type x25519, rsa-2048/4096 or kyber-768, not {}",
                    key_type.as_str()
                )));
            }
            crypto::verify_integrity_with_private_key(
                state.input.trim(),
                key_type,
                &secret,
            )?;
        }
        _ => {
            let key_material = match state.auth_method {
                VerifyAuthMethod::Password => {
                    if state.password.is_empty() {
                        return Err(Error::InvalidParams(
                            "Password is required".to_string(),
                        ));
                    }
                    state.password.clone().into_bytes()
                }
                VerifyAuthMethod::PasswordFile => {
                    if state.password_file.trim().is_empty() {
                        return Err(Error::InvalidParams(
                            "Provide the password file".to_string(),
                        ));
                    }
                    read_file(state.password_file.trim(), "password file")?
                }
                VerifyAuthMethod::PasswordEnv => {
                    if state.password_env.trim().is_empty() {
                        return Err(Error::InvalidParams(
                            "Provide the environment variable name".to_string(),
                        ));
                    }
                    env::var(state.password_env.trim())
                        .map_err(|e| {
                            Error::InvalidParams(format!("Environment variable: {e}"))
                        })?
                        .into_bytes()
                }
                VerifyAuthMethod::KeyFile => {
                    if state.key_file.trim().is_empty() {
                        return Err(Error::InvalidParams(
                            "Provide the key file".to_string(),
                        ));
                    }
                    key::load_key_material(
                        state.key_file.trim(),
                        resolve_key_password(&state.key_password),
                    )?
                }
                VerifyAuthMethod::PrivateKey => unreachable!(),
            };
            crypto::verify_integrity(state.input.trim(), &key_material)?;
        }
    }
    Ok(TaskResult::text(format!(
        "✓ Integrity verified successfully for {}",
        state.input
    )))
}

pub fn sign_task(state: SignatureState) -> Result<TaskResult> {
    if state.sign_input.trim().is_empty() || state.sign_private_key.trim().is_empty() {
        return Err(Error::InvalidParams(
            "The file to sign and the private key are required".to_string(),
        ));
    }
    let (key_type, secret) = key::load_secret_key_material(
        state.sign_private_key.trim(),
        resolve_key_password(&state.sign_key_password),
    )?;
    if key_type != KeyType::Ed25519 {
        return Err(Error::InvalidParams(format!(
            "Private key must be of type ed25519, not {}",
            key_type.as_str()
        )));
    }
    let output = if state.sign_output.trim().is_empty() {
        format!("{}.sig", state.sign_input.trim())
    } else {
        state.sign_output.trim().to_string()
    };
    if output == state.sign_input.trim() {
        return Err(Error::InvalidParams(
            "Signature file must be different from the input file".to_string(),
        ));
    }
    let sig = signature::sign_file(state.sign_input.trim(), &secret)?;
    signature::save_signature_file(&output, &sig)?;
    Ok(TaskResult::text(format!(
        "Signature written to {}\nSigner fingerprint: {}",
        output,
        sig.fingerprint_hex()
    )))
}

pub fn verify_signature_task(state: SignatureState) -> Result<TaskResult> {
    if state.verify_input.trim().is_empty()
        || state.verify_signature.trim().is_empty()
        || state.verify_public_key.trim().is_empty()
    {
        return Err(Error::InvalidParams(
            "The file, signature and public key are required".to_string(),
        ));
    }
    let sig = signature::load_signature_file(state.verify_signature.trim())?;
    let (key_type, public_key) = key::load_public_key_material(state.verify_public_key.trim())?;
    if key_type != KeyType::Ed25519 {
        return Err(Error::InvalidParams(format!(
            "Public key must be of type ed25519, not {}",
            key_type.as_str()
        )));
    }
    signature::verify_file_signature(state.verify_input.trim(), &sig, &public_key)?;
    Ok(TaskResult::text(format!(
        "✓ Signature verified successfully for {}\nSigner fingerprint: {}",
        state.verify_input,
        sig.fingerprint_hex()
    )))
}

pub fn csr_generate_task(state: CsrGenerateState) -> Result<TaskResult> {
    if state.private_key.trim().is_empty() || state.output.trim().is_empty() {
        return Err(Error::InvalidParams(
            "The private key and output file are required".to_string(),
        ));
    }
    let (key_type, secret) = key::load_secret_key_material(
        state.private_key.trim(),
        resolve_key_password(&state.key_password),
    )?;
    let options = parse_certificate_options(&state.subject, &state.san, &state.extensions, false)?;
    let bytes = cert::generate_csr(
        key_type,
        &secret,
        &options,
        parse_signature_hash(&state.signature_hash)?,
        parse_cert_format(&state.format)?,
    )?;
    fs::write(state.output.trim(), bytes)?;
    let info = cert::csr_info(&fs::read(state.output.trim())?)?;
    Ok(TaskResult::text(format!(
        "CSR written to {}\n\n{}",
        state.output, info
    )))
}

pub fn csr_inspect_task(path: String) -> Result<TaskResult> {
    if path.trim().is_empty() {
        return Err(Error::InvalidParams("Provide a CSR file".to_string()));
    }
    let data = read_file(path.trim(), "CSR file")?;
    Ok(TaskResult::text(cert::csr_info(&data)?))
}

pub fn csr_verify_task(path: String) -> Result<TaskResult> {
    if path.trim().is_empty() {
        return Err(Error::InvalidParams("Provide a CSR file".to_string()));
    }
    let data = read_file(path.trim(), "CSR file")?;
    cert::verify_csr(&data)?;
    Ok(TaskResult::text(format!(
        "✓ CSR signature verified successfully: {}",
        path
    )))
}

pub fn cert_create_task(state: CertCreateState, force_ca: bool) -> Result<TaskResult> {
    if state.private_key.trim().is_empty() || state.output.trim().is_empty() {
        return Err(Error::InvalidParams(
            "The private key and output file are required".to_string(),
        ));
    }
    let (key_type, secret) = key::load_secret_key_material(
        state.private_key.trim(),
        resolve_key_password(&state.key_password),
    )?;
    let options = parse_certificate_options(&state.subject, &state.san, &state.extensions, force_ca)?;
    let validity = parse_validity(&state.validity)?;
    let bytes = cert::create_self_signed(
        key_type,
        &secret,
        &options,
        force_ca,
        &validity,
        optional_string(&state.validity.serial),
        parse_signature_hash(&state.validity.signature_hash)?,
        parse_cert_format(&state.format)?,
    )?;
    fs::write(state.output.trim(), bytes)?;
    let info = cert::certificate_info(&fs::read(state.output.trim())?)?;
    Ok(TaskResult::text(format!(
        "{} written to {}\n\n{}",
        if force_ca {
            "CA certificate"
        } else {
            "Self-signed certificate"
        },
        state.output,
        info
    )))
}

pub fn cert_issue_task(state: IssueState) -> Result<TaskResult> {
    if state.csr.trim().is_empty()
        || state.ca_cert.trim().is_empty()
        || state.ca_key.trim().is_empty()
        || state.output.trim().is_empty()
    {
        return Err(Error::InvalidParams(
            "CSR, CA certificate, CA key and output are required".to_string(),
        ));
    }
    let csr_bytes = read_file(state.csr.trim(), "CSR")?;
    let ca_cert_bytes = read_file(state.ca_cert.trim(), "CA certificate")?;
    let (ca_key_type, ca_secret) = key::load_secret_key_material(
        state.ca_key.trim(),
        resolve_key_password(&state.key_password),
    )?;
    let options = parse_issue_options(&state.add_san, &state.extensions)?;
    let validity = parse_validity(&state.validity)?;
    let bytes = cert::issue_certificate(
        &csr_bytes,
        &ca_cert_bytes,
        ca_key_type,
        &ca_secret,
        &options,
        &validity,
        optional_string(&state.validity.serial),
        parse_signature_hash(&state.validity.signature_hash)?,
        parse_cert_format(&state.format)?,
    )?;
    fs::write(state.output.trim(), bytes)?;
    let info = cert::certificate_info(&fs::read(state.output.trim())?)?;
    Ok(TaskResult::text(format!(
        "Certificate issued: {}\n\n{}",
        state.output, info
    )))
}

pub fn cert_inspect_task(path: String) -> Result<TaskResult> {
    if path.trim().is_empty() {
        return Err(Error::InvalidParams(
            "Provide a certificate file".to_string(),
        ));
    }
    let data = read_file(path.trim(), "certificate")?;
    Ok(TaskResult::text(cert::certificate_info(&data)?))
}

pub fn cert_verify_chain_task(state: CertState) -> Result<TaskResult> {
    if state.verify_chain_cert.trim().is_empty() || state.verify_chain_ca.trim().is_empty() {
        return Err(Error::InvalidParams(
            "The leaf certificate and CA certificate are required".to_string(),
        ));
    }
    let leaf = read_file(state.verify_chain_cert.trim(), "leaf certificate")?;
    let ca = read_file(state.verify_chain_ca.trim(), "CA certificate")?;
    let mut intermediates = Vec::new();
    for path in split_lines(&state.verify_chain_intermediates) {
        intermediates.push(read_file(&path, "intermediate certificate")?);
    }
    cert::verify_certificate_chain(
        &leaf,
        &ca,
        &intermediates,
        state.verify_chain_ignore_validity,
    )?;
    Ok(TaskResult::text(format!(
        "✓ Certificate chain verified successfully for {}",
        state.verify_chain_cert
    )))
}

pub fn cert_bundle_task(state: CertState) -> Result<TaskResult> {
    if state.bundle_cert.trim().is_empty() || state.bundle_output.trim().is_empty() {
        return Err(Error::InvalidParams(
            "The leaf certificate and output file are required".to_string(),
        ));
    }
    let leaf = read_file(state.bundle_cert.trim(), "leaf certificate")?;
    let mut intermediates = Vec::new();
    for path in split_lines(&state.bundle_intermediates) {
        intermediates.push(read_file(&path, "intermediate certificate")?);
    }
    let ca = if let Some(path) = optional_string(&state.bundle_ca) {
        Some(read_file(path, "CA certificate")?)
    } else {
        None
    };
    let bundle = cert::bundle_certificates(&leaf, &intermediates, ca.as_deref())?;
    fs::write(state.bundle_output.trim(), bundle)?;
    Ok(TaskResult::text(format!(
        "PEM bundle written to {}",
        state.bundle_output
    )))
}

pub fn cert_convert_task(state: CertState) -> Result<TaskResult> {
    if state.convert_input.trim().is_empty() || state.convert_output.trim().is_empty() {
        return Err(Error::InvalidParams(
            "Input and output files are required".to_string(),
        ));
    }
    let data = read_file(state.convert_input.trim(), "certificate")?;
    let converted = cert::convert_certificate(&data, parse_cert_format(&state.convert_format)?)?;
    fs::write(state.convert_output.trim(), converted)?;
    Ok(TaskResult::text(format!(
        "Certificate converted: {} -> {}",
        state.convert_input, state.convert_output
    )))
}

pub fn benchmark_task(state: BenchmarkState) -> Result<TaskResult> {
    if state.algorithms.is_empty() {
        return Err(Error::InvalidParams(
            "Select at least one benchmark algorithm".to_string(),
        ));
    }
    let data_size = state
        .data_size
        .trim()
        .parse::<usize>()
        .map_err(|_| Error::InvalidParams("Invalid data size".to_string()))?;
    if data_size == 0 {
        return Err(Error::InvalidParams(
            "Data size must be greater than zero".to_string(),
        ));
    }
    let algos: Vec<&str> = state.algorithms.iter().map(String::as_str).collect();
    let results = crypto::run_benchmark(&algos, data_size)?;
    let mut lines = Vec::new();
    for result in &results {
        if let Some(throughput) = result.throughput_mb_per_sec() {
            lines.push(format!(
                "{}: {:?} — {:.2} Mio/s",
                result.label, result.duration, throughput
            ));
        } else {
            lines.push(format!("{}: {:?}", result.label, result.duration));
        }
    }
    Ok(TaskResult {
        text: lines.join("\n"),
        benchmark: Some(results),
    })
}
