use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use crate::cli::args::{
    BenchmarkArgs, CaCommand, CertArgs, CertBundleArgs, CertCommand, CertConvertArgs,
    CertCreateArgs, CertExtensionArgs, CertFormatArg, CertInputArgs, CertSanArgs, CertSubjectArgs,
    CertVerifyChainArgs, Command, CsrArgs, CsrCommand, CsrGenerateArgs, DecryptArgs, EncryptArgs,
    HashArgs, InfoArgs, IssueArgs, KeyArgs, KeyCommand, KeyConvertArgs, KeyFingerprintArgs,
    KeyGenerateArgs, KeyInfoArgs, KeyPasswordArgs, SignatureHashArg, SignArgs, VerifyArgs,
    VerifySignatureArgs,
};
use crate::error::{Error, Result};
use crate::keyfile::KeyType;
use crate::{cert, crypto, hashing, header, key, signature};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const AUTHOR: &str = "Philippe TEMESI";
const WEBSITE: &str = "https://www.tems.be";
const YEAR: &str = "2026";

pub fn execute(command: Command) -> Result<()> {
    match command {
        Command::Encrypt(args) => encrypt(args),
        Command::Decrypt(args) => decrypt(args),
        Command::Hash(args) => hash(args),
        Command::Key(args) => key_command(args),
        Command::Info(args) => info(args),
        Command::Verify(args) => verify(args),
        Command::Sign(args) => sign(args),
        Command::VerifySignature(args) => verify_signature(args),
        Command::Cert(args) => cert_command(args),
        Command::Benchmark(args) => benchmark(args),
    }
}

fn resolve_key_password(
    legacy_ask: bool,
    args: &KeyPasswordArgs,
    prompt: &str,
) -> Result<Option<String>> {
    if let Some(password) = &args.key_password {
        return Ok(Some(password.clone()));
    }
    if args.ask_key_password || legacy_ask {
        use rpassword::read_password;
        eprint!("{}", prompt);
        io::stdout().flush()?;
        return Ok(Some(read_password()?));
    }
    if let Some(path) = &args.key_password_file {
        let content = fs::read_to_string(path)?;
        return Ok(Some(
            content
                .trim_end_matches(|c| c == '\r' || c == '\n')
                .to_string(),
        ));
    }
    if let Some(var_name) = &args.key_password_env {
        return Ok(Some(env::var(var_name).map_err(|e| {
            Error::InvalidParams(format!("Environment variable error: {}", e))
        })?));
    }
    Ok(None)
}

fn collect_recipient_public_keys(args: &EncryptArgs) -> Result<Vec<crypto::RecipientPublicKey>> {
    let mut recipients = Vec::new();
    let mut has_kyber = false;
    let all_paths = args
        .recipient
        .iter()
        .map(|path| (path, false))
        .chain(args.recipient_kyber.iter().map(|path| (path, true)));

    for (path, require_kyber) in all_paths {
        let (key_type, public_key) = key::load_public_key_material(path)?;
        if key_type == KeyType::Ed25519 {
            return Err(Error::InvalidParams(format!(
                "recipient '{}' is an Ed25519 key; Ed25519 is reserved for signatures and cannot be used for encryption",
                path
            )));
        }
        if require_kyber && key_type != KeyType::Kyber768 {
            return Err(Error::InvalidParams(format!(
                "--recipient-kyber '{}' must reference a kyber-768 public key, got {}",
                path,
                key_type.as_str()
            )));
        }
        if let Some(expected) = args.asymmetric {
            if key_type.as_str() != expected.as_str() {
                return Err(Error::InvalidParams(format!(
                    "recipient '{}' uses key type {}, but --asymmetric {} was requested",
                    path,
                    key_type.as_str(),
                    expected.as_str()
                )));
            }
        }
        if key_type == KeyType::Kyber768 {
            has_kyber = true;
        }
        recipients.push(crypto::RecipientPublicKey {
            key_type,
            public_key,
        });
    }

    if args.kyber_hybrid && !has_kyber {
        return Err(Error::InvalidParams(
            "--kyber-hybrid requires at least one kyber-768 recipient key".to_string(),
        ));
    }

    Ok(recipients)
}

fn encrypt(args: EncryptArgs) -> Result<()> {
    args.validate()?;

    let input = &args.input;
    let output = &args.output;
    let symmetric = args.symmetric.as_str();
    let compression = args.compression.as_str();
    let compress_level = args.compress_level_value();
    let integrity = args.integrity.as_str();
    let kdf = args.kdf_value().as_str();
    let kdf_params = args.kdf_params.as_deref();

    let recipient_files_count = args.recipient.len() + args.recipient_kyber.len();
    let recipient_mode =
        recipient_files_count > 0 || args.kyber_hybrid || args.asymmetric.is_some();

    if recipient_mode {
        let recipients = collect_recipient_public_keys(&args)?;
        let input_path = Path::new(input);

        if input_path.is_dir() {
            fs::create_dir_all(output)?;
            let walker = walkdir::WalkDir::new(input_path).follow_links(false);

            for entry in walker {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        eprintln!("Error walking directory: {}", e);
                        continue;
                    }
                };
                let path = entry.path();

                if path.is_file() {
                    if !args.include_hidden {
                        if let Some(name) = path.file_name() {
                            if name.to_string_lossy().starts_with('.') {
                                if args.progress {
                                    eprintln!("Skipping hidden file: {}", path.display());
                                }
                                continue;
                            }
                        }
                    }

                    let rel_path = match path.strip_prefix(input_path) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("Error stripping prefix: {}", e);
                            continue;
                        }
                    };
                    let output_path = Path::new(output).join(rel_path).with_extension("tcrypt");

                    if let Some(parent) = output_path.parent() {
                        fs::create_dir_all(parent)?;
                    }

                    if args.progress {
                        eprintln!(
                            "Encrypting: {} -> {}",
                            path.display(),
                            output_path.display()
                        );
                    }

                    let path_str = path
                        .to_str()
                        .ok_or_else(|| Error::InvalidParams("Invalid path".to_string()))?;
                    let output_str = output_path
                        .to_str()
                        .ok_or_else(|| Error::InvalidParams("Invalid path".to_string()))?;

                    match crypto::encrypt_file_for_recipients(
                        path_str,
                        output_str,
                        &recipients,
                        symmetric,
                        compression,
                        compress_level,
                        integrity,
                        args.preserve_mode,
                        args.preserve_timestamps,
                        false,
                    ) {
                        Ok(_) => {
                            if args.remove_original {
                                fs::remove_file(path)?;
                                if args.progress {
                                    eprintln!("Removed original: {}", path.display());
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("Error encrypting {}: {}", path.display(), e);
                            if args.remove_original {
                                eprintln!("WARNING: --remove-original was specified but encryption failed for some files");
                            }
                        }
                    }
                }
            }

            if args.progress {
                eprintln!("Directory encryption completed");
            }
        } else {
            if args.progress {
                eprintln!("Encrypting: {} -> {}", input, output);
            }

            crypto::encrypt_file_for_recipients(
                input,
                output,
                &recipients,
                symmetric,
                compression,
                compress_level,
                integrity,
                args.preserve_mode,
                args.preserve_timestamps,
                args.progress,
            )?;

            if args.remove_original {
                fs::remove_file(input)?;
                if args.progress {
                    eprintln!("Removed original: {}", input);
                }
            }

            if args.progress {
                eprintln!("Encryption completed");
            }
        }

        return Ok(());
    }

    let key_password =
        resolve_key_password(false, &args.key_password, "Password to unlock key: ")?;
    let key_material = if let Some(kf) = &args.key_file {
        crypto::read_key_file(kf, key_password.as_deref())?
    } else if args.key_stdin {
        let mut key = Vec::new();
        io::stdin().read_to_end(&mut key)?;
        key
    } else if let Some(pw) = &args.password {
        pw.as_bytes().to_vec()
    } else if args.ask_password {
        use rpassword::read_password;
        eprint!("Password: ");
        io::stdout().flush()?;
        let pw = read_password()?;
        pw.into_bytes()
    } else if let Some(pf) = &args.password_file {
        fs::read(pf)?
    } else if let Some(pe) = &args.password_env {
        env::var(pe)
            .map_err(|e| Error::InvalidParams(format!("Environment variable error: {}", e)))?
            .into_bytes()
    } else {
        return Err(Error::InvalidParams(
            "No authentication method provided".to_string(),
        ));
    };

    let auth_type = if args.key_file.is_some() || args.key_stdin {
        header::AuthType::KeyFile
    } else {
        header::AuthType::Password
    };
    let input_path = Path::new(input);

    if input_path.is_dir() {
        fs::create_dir_all(output)?;
        let walker = walkdir::WalkDir::new(input_path).follow_links(false);

        for entry in walker {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("Error walking directory: {}", e);
                    continue;
                }
            };
            let path = entry.path();

            if path.is_file() {
                if !args.include_hidden {
                    if let Some(name) = path.file_name() {
                        if name.to_string_lossy().starts_with('.') {
                            if args.progress {
                                eprintln!("Skipping hidden file: {}", path.display());
                            }
                            continue;
                        }
                    }
                }

                let rel_path = match path.strip_prefix(input_path) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Error stripping prefix: {}", e);
                        continue;
                    }
                };
                let output_path = Path::new(output).join(rel_path).with_extension("tcrypt");

                if let Some(parent) = output_path.parent() {
                    fs::create_dir_all(parent)?;
                }

                if args.progress {
                    eprintln!(
                        "Encrypting: {} -> {}",
                        path.display(),
                        output_path.display()
                    );
                }

                let path_str = path
                    .to_str()
                    .ok_or_else(|| Error::InvalidParams("Invalid path".to_string()))?;
                let output_str = output_path
                    .to_str()
                    .ok_or_else(|| Error::InvalidParams("Invalid path".to_string()))?;

                match crypto::encrypt_file(
                    path_str,
                    output_str,
                    &key_material,
                    auth_type,
                    symmetric,
                    None,
                    None,
                    compression,
                    compress_level,
                    kdf,
                    kdf_params,
                    integrity,
                    args.preserve_mode,
                    args.preserve_timestamps,
                    false,
                ) {
                    Ok(_) => {
                        if args.remove_original {
                            fs::remove_file(path)?;
                            if args.progress {
                                eprintln!("Removed original: {}", path.display());
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Error encrypting {}: {}", path.display(), e);
                        if args.remove_original {
                            eprintln!("WARNING: --remove-original was specified but encryption failed for some files");
                        }
                    }
                }
            }
        }

        if args.progress {
            eprintln!("Directory encryption completed");
        }
    } else {
        if args.progress {
            eprintln!("Encrypting: {} -> {}", input, output);
        }

        crypto::encrypt_file(
            input,
            output,
            &key_material,
            auth_type,
            symmetric,
            None,
            None,
            compression,
            compress_level,
            kdf,
            kdf_params,
            integrity,
            args.preserve_mode,
            args.preserve_timestamps,
            args.progress,
        )?;

        if args.remove_original {
            fs::remove_file(input)?;
            if args.progress {
                eprintln!("Removed original: {}", input);
            }
        }

        if args.progress {
            eprintln!("Encryption completed");
        }
    }

    Ok(())
}

fn decrypt(args: DecryptArgs) -> Result<()> {
    args.validate()?;

    let input = &args.input;
    let output = &args.output;

    if args.kyber_hybrid || args.private_key.is_some() {
        let (private_key_path, source_flag) = if args.kyber_hybrid {
            (
                args.private_kyber.as_deref().ok_or_else(|| {
                    Error::InvalidParams(
                        "--private-kyber required for hybrid decryption".to_string(),
                    )
                })?,
                "--private-kyber",
            )
        } else {
            (
                args.private_key.as_deref().ok_or_else(|| {
                    Error::InvalidParams("--private-key required for asymmetric decryption".to_string())
                })?,
                "--private-key",
            )
        };
        let key_password =
            resolve_key_password(false, &args.key_password, "Password to unlock key: ")?;
        let (private_key_type, private_bytes) =
            key::load_secret_key_material(private_key_path, key_password.as_deref())?;
        if !matches!(
            private_key_type,
            KeyType::X25519 | KeyType::Rsa2048 | KeyType::Rsa4096 | KeyType::Kyber768
        ) {
            return Err(Error::InvalidParams(format!(
                "{} must reference an asymmetric private key (x25519, rsa-2048/4096 or kyber-768), got {}",
                source_flag,
                private_key_type.as_str()
            )));
        }
        if args.kyber_hybrid && private_key_type != KeyType::Kyber768 {
            return Err(Error::InvalidParams(format!(
                "--private-kyber must reference a kyber-768 private key, got {}",
                private_key_type.as_str()
            )));
        }
        let input_path = Path::new(input);

        if input_path.is_dir() {
            fs::create_dir_all(output)?;
            let walker = walkdir::WalkDir::new(input_path);

            for entry in walker {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        eprintln!("Error walking directory: {}", e);
                        continue;
                    }
                };
                let path = entry.path();

                if path.is_file() && path.extension().map_or(false, |ext| ext == "tcrypt") {
                    let rel_path = match path.strip_prefix(input_path) {
                        Ok(p) => p,
                        Err(e) => {
                            eprintln!("Error stripping prefix: {}", e);
                            continue;
                        }
                    };
                    let output_path = Path::new(output).join(rel_path).with_extension("");

                    if let Some(parent) = output_path.parent() {
                        fs::create_dir_all(parent)?;
                    }

                    if args.no_clobber && output_path.exists() {
                        if args.progress {
                            eprintln!("Skipping (exists): {}", output_path.display());
                        }
                        continue;
                    }

                    if args.progress {
                        eprintln!("Decrypting: {} -> {}", path.display(), output_path.display());
                    }

                    let path_str = path
                        .to_str()
                        .ok_or_else(|| Error::InvalidParams("Invalid path".to_string()))?;
                    let output_str = output_path
                        .to_str()
                        .ok_or_else(|| Error::InvalidParams("Invalid path".to_string()))?;

                    match crypto::decrypt_file_with_private_key(
                        path_str,
                        output_str,
                        private_key_type,
                        &private_bytes,
                        args.no_decompress,
                        args.verify_integrity,
                        args.restore_mode,
                        args.restore_timestamps,
                        false,
                    ) {
                        Ok(_) => {
                            if args.remove_encrypted {
                                fs::remove_file(path)?;
                                if args.progress {
                                    eprintln!("Removed encrypted: {}", path.display());
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("Error decrypting {}: {}", path.display(), e);
                            if args.remove_encrypted {
                                eprintln!("WARNING: --remove-encrypted was specified but decryption failed for some files");
                            }
                        }
                    }
                }
            }

            if args.progress {
                eprintln!("Directory decryption completed");
            }
        } else {
            if !input_path.extension().map_or(false, |ext| ext == "tcrypt") {
                eprintln!("Warning: File does not have .tcrypt extension");
            }

            if args.no_clobber && Path::new(output).exists() {
                return Err(Error::InvalidParams(
                    "Output file exists (--no-clobber)".to_string(),
                ));
            }

            if args.progress {
                eprintln!("Decrypting: {} -> {}", input, output);
            }

            crypto::decrypt_file_with_private_key(
                input,
                output,
                private_key_type,
                &private_bytes,
                args.no_decompress,
                args.verify_integrity,
                args.restore_mode,
                args.restore_timestamps,
                args.progress,
            )?;

            if args.remove_encrypted {
                fs::remove_file(input)?;
                if args.progress {
                    eprintln!("Removed encrypted: {}", input);
                }
            }

            if args.progress {
                eprintln!("Decryption completed");
            }
        }

        return Ok(());
    }

    let key_password =
        resolve_key_password(false, &args.key_password, "Password to unlock key: ")?;
    let key_material = if let Some(kf) = &args.key_file {
        crypto::read_key_file(kf, key_password.as_deref())?
    } else if args.key_stdin {
        let mut key = Vec::new();
        io::stdin().read_to_end(&mut key)?;
        key
    } else if let Some(pw) = &args.password {
        pw.as_bytes().to_vec()
    } else if args.ask_password {
        use rpassword::read_password;
        eprint!("Password: ");
        io::stdout().flush()?;
        let pw = read_password()?;
        pw.into_bytes()
    } else if let Some(pf) = &args.password_file {
        fs::read(pf)?
    } else if let Some(pe) = &args.password_env {
        env::var(pe)
            .map_err(|e| Error::InvalidParams(format!("Environment variable error: {}", e)))?
            .into_bytes()
    } else {
        return Err(Error::InvalidParams(
            "No authentication method provided".to_string(),
        ));
    };

    let input_path = Path::new(input);

    if input_path.is_dir() {
        fs::create_dir_all(output)?;
        let walker = walkdir::WalkDir::new(input_path);

        for entry in walker {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("Error walking directory: {}", e);
                    continue;
                }
            };
            let path = entry.path();

            if path.is_file() && path.extension().map_or(false, |ext| ext == "tcrypt") {
                let rel_path = match path.strip_prefix(input_path) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Error stripping prefix: {}", e);
                        continue;
                    }
                };
                let output_path = Path::new(output).join(rel_path).with_extension("");

                if let Some(parent) = output_path.parent() {
                    fs::create_dir_all(parent)?;
                }

                if args.no_clobber && output_path.exists() {
                    if args.progress {
                        eprintln!("Skipping (exists): {}", output_path.display());
                    }
                    continue;
                }

                if args.progress {
                    eprintln!("Decrypting: {} -> {}", path.display(), output_path.display());
                }

                let path_str = path
                    .to_str()
                    .ok_or_else(|| Error::InvalidParams("Invalid path".to_string()))?;
                let output_str = output_path
                    .to_str()
                    .ok_or_else(|| Error::InvalidParams("Invalid path".to_string()))?;

                match crypto::decrypt_file(
                    path_str,
                    output_str,
                    &key_material,
                    args.no_decompress,
                    args.verify_integrity,
                    args.restore_mode,
                    args.restore_timestamps,
                    false,
                ) {
                    Ok(_) => {
                        if args.remove_encrypted {
                            fs::remove_file(path)?;
                            if args.progress {
                                eprintln!("Removed encrypted: {}", path.display());
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Error decrypting {}: {}", path.display(), e);
                        if args.remove_encrypted {
                            eprintln!("WARNING: --remove-encrypted was specified but decryption failed for some files");
                        }
                    }
                }
            }
        }

        if args.progress {
            eprintln!("Directory decryption completed");
        }
    } else {
        if !input_path.extension().map_or(false, |ext| ext == "tcrypt") {
            eprintln!("Warning: File does not have .tcrypt extension");
        }

        if args.no_clobber && Path::new(output).exists() {
            return Err(Error::InvalidParams(
                "Output file exists (--no-clobber)".to_string(),
            ));
        }

        if args.progress {
            eprintln!("Decrypting: {} -> {}", input, output);
        }

        crypto::decrypt_file(
            input,
            output,
            &key_material,
            args.no_decompress,
            args.verify_integrity,
            args.restore_mode,
            args.restore_timestamps,
            args.progress,
        )?;

        if args.remove_encrypted {
            fs::remove_file(input)?;
            if args.progress {
                eprintln!("Removed encrypted: {}", input);
            }
        }

        if args.progress {
            eprintln!("Decryption completed");
        }
    }

    Ok(())
}

fn write_hash_output(output: hashing::HashOutput, output_path: Option<&str>) -> Result<()> {
    match output {
        hashing::HashOutput::Text(text) => {
            if let Some(path) = output_path {
                fs::write(path, text)?;
            } else {
                println!("{}", text);
            }
        }
        hashing::HashOutput::Raw(bytes) => {
            if let Some(path) = output_path {
                fs::write(path, bytes)?;
            } else {
                let stdout = io::stdout();
                let mut handle = stdout.lock();
                handle.write_all(&bytes)?;
                handle.flush()?;
            }
        }
    }
    Ok(())
}

fn finish_single_hash(
    result: hashing::HashResult,
    check: Option<&str>,
    format: &str,
    output_path: Option<&str>,
) -> Result<()> {
    if let Some(expected) = check {
        hashing::verify_hash(&result.digest, expected, format)?;
        println!("✓ Hash verified successfully");
        Ok(())
    } else {
        let output = hashing::format_single_result(&result, format)?;
        write_hash_output(output, output_path)
    }
}

fn hash(args: HashArgs) -> Result<()> {
    args.validate()?;

    let format = args.format.as_str();
    let iterations = args.iterations;
    let salt_data = if let Some(s) = &args.salt {
        s.as_bytes().to_vec()
    } else if let Some(sf) = &args.salt_file {
        fs::read(sf)?
    } else {
        Vec::new()
    };

    if args.stdin {
        let stdin = io::stdin();
        let mut handle = stdin.lock();

        if let Some(algo_list) = &args.algorithms {
            let algos: Vec<&str> = algo_list.iter().map(|a| a.as_str()).collect();
            let results =
                hashing::hash_reader_streaming_results(&mut handle, &algos, &salt_data, iterations)?;
            let formatted = hashing::format_multiple_results(&results, format)?;
            write_hash_output(formatted, args.output.as_deref())?;
        } else {
            let algorithm = args.algorithm_value().as_str();
            let result = hashing::hash_reader_single_result(
                &mut handle,
                algorithm,
                &salt_data,
                iterations,
            )?;
            finish_single_hash(
                result,
                args.check.as_deref(),
                format,
                args.output.as_deref(),
            )?;
        }
    } else if let Some(input_path) = &args.input {
        let input_path_obj = Path::new(input_path);

        if input_path_obj.is_dir() {
            let walker = walkdir::WalkDir::new(input_path_obj).follow_links(false);
            let mut results: Vec<(String, Vec<hashing::HashResult>)> = Vec::new();

            for entry in walker {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        eprintln!("Error walking directory: {}", e);
                        continue;
                    }
                };
                let path = entry.path();

                if path.is_file() {
                    if !args.include_hidden {
                        if let Some(name) = path.file_name() {
                            if name.to_string_lossy().starts_with('.') {
                                continue;
                            }
                        }
                    }

                    if let Some(algo_list) = &args.algorithms {
                        let algos: Vec<&str> = algo_list.iter().map(|a| a.as_str()).collect();
                        let file = fs::File::open(path)?;
                        let mut reader = io::BufReader::new(file);
                        let hashes = hashing::hash_reader_streaming_results(
                            &mut reader,
                            &algos,
                            &salt_data,
                            iterations,
                        )?;
                        results.push((path.display().to_string(), hashes));
                    } else {
                        let algorithm = args.algorithm_value().as_str();
                        let result = hashing::hash_file_result(
                            path.to_str().unwrap(),
                            algorithm,
                            &salt_data,
                            iterations,
                        )?;
                        results.push((path.display().to_string(), vec![result]));
                    }
                }
            }

            for (path, hashes) in results {
                println!("{}:", path);
                for result in hashes {
                    println!(
                        "  {}: {}",
                        result.algorithm,
                        result.format_text(format)?
                    );
                }
            }
        } else if let Some(algo_list) = &args.algorithms {
            let algos: Vec<&str> = algo_list.iter().map(|a| a.as_str()).collect();
            let file = fs::File::open(input_path)?;
            let mut reader = io::BufReader::new(file);
            let results = hashing::hash_reader_streaming_results(
                &mut reader,
                &algos,
                &salt_data,
                iterations,
            )?;
            let formatted = hashing::format_multiple_results(&results, format)?;
            write_hash_output(formatted, args.output.as_deref())?;
        } else {
            let algorithm = args.algorithm_value().as_str();
            let result = hashing::hash_file_result(input_path, algorithm, &salt_data, iterations)?;
            finish_single_hash(
                result,
                args.check.as_deref(),
                format,
                args.output.as_deref(),
            )?;
        }
    } else {
        return Err(Error::InvalidParams("No input specified".to_string()));
    }

    Ok(())
}

fn key_command(args: KeyArgs) -> Result<()> {
    match args.command {
        KeyCommand::Generate(args) => key_generate(args),
        KeyCommand::Info(args) => key_info(args),
        KeyCommand::Fingerprint(args) => key_fingerprint(args),
        KeyCommand::Convert(args) => key_convert(args),
    }
}

fn key_generate(args: KeyGenerateArgs) -> Result<()> {
    args.validate()?;

    let password = resolve_key_password(
        args.ask_password,
        &args.key_password,
        "Password to protect the key: ",
    )?;

    key::generate_key(
        args.key_type.as_str(),
        &args.output,
        args.public.as_deref(),
        args.format.as_str(),
        args.seed_from_password.as_deref(),
        password,
        args.no_encrypt,
        args.permissions.as_deref(),
    )?;

    println!("Key generated successfully: {}", args.output);
    Ok(())
}

fn key_info(args: KeyInfoArgs) -> Result<()> {
    key::print_key_info(&args.key_file, args.verbose)?;
    Ok(())
}

fn key_fingerprint(args: KeyFingerprintArgs) -> Result<()> {
    args.validate()?;
    let algorithm = args.algorithm.as_str();
    let key_password =
        resolve_key_password(false, &args.key_password, "Password to unlock key: ")?;
    let fingerprint =
        key::calculate_fingerprint(&args.key_file, algorithm, key_password.as_deref())?;
    println!("Fingerprint ({}): {}", algorithm, fingerprint);
    Ok(())
}

fn key_convert(args: KeyConvertArgs) -> Result<()> {
    key::convert_key(
        &args.input,
        &args.output,
        args.from.as_str(),
        args.to.as_str(),
    )?;
    println!("Conversion completed: {} -> {}", args.input, args.output);
    Ok(())
}

fn info(args: InfoArgs) -> Result<()> {
    header::print_file_info(&args.input, args.verbose)?;
    Ok(())
}

fn verify(args: VerifyArgs) -> Result<()> {
    args.validate()?;
    if args.kyber_hybrid || args.private_key.is_some() {
        let (private_key_path, source_flag) = if args.kyber_hybrid {
            (
                args.private_kyber.as_deref().ok_or_else(|| {
                    Error::InvalidParams(
                        "--private-kyber required for hybrid verification".to_string(),
                    )
                })?,
                "--private-kyber",
            )
        } else {
            (
                args.private_key.as_deref().ok_or_else(|| {
                    Error::InvalidParams(
                        "--private-key required for asymmetric verification".to_string(),
                    )
                })?,
                "--private-key",
            )
        };
        let key_password =
            resolve_key_password(false, &args.key_password, "Password to unlock key: ")?;
        let (private_key_type, private_bytes) =
            key::load_secret_key_material(private_key_path, key_password.as_deref())?;
        if !matches!(
            private_key_type,
            KeyType::X25519 | KeyType::Rsa2048 | KeyType::Rsa4096 | KeyType::Kyber768
        ) {
            return Err(Error::InvalidParams(format!(
                "{} must reference an asymmetric private key (x25519, rsa-2048/4096 or kyber-768), got {}",
                source_flag,
                private_key_type.as_str()
            )));
        }
        if args.kyber_hybrid && private_key_type != KeyType::Kyber768 {
            return Err(Error::InvalidParams(format!(
                "--private-kyber must reference a kyber-768 private key, got {}",
                private_key_type.as_str()
            )));
        }
        crypto::verify_integrity_with_private_key(
            &args.input,
            private_key_type,
            &private_bytes,
        )?;
    } else {
        let key_password =
            resolve_key_password(false, &args.key_password, "Password to unlock key: ")?;
        let key_material = if let Some(kf) = &args.key_file {
            crypto::read_key_file(kf, key_password.as_deref())?
        } else if args.key_stdin {
            let mut key = Vec::new();
            io::stdin().read_to_end(&mut key)?;
            key
        } else if let Some(pw) = &args.password {
            pw.as_bytes().to_vec()
        } else if args.ask_password {
            use rpassword::read_password;
            eprint!("Password: ");
            io::stdout().flush()?;
            read_password()?.into_bytes()
        } else if let Some(pf) = &args.password_file {
            fs::read(pf)?
        } else if let Some(pe) = &args.password_env {
            env::var(pe)
                .map_err(|e| Error::InvalidParams(format!("Environment variable error: {}", e)))?
                .into_bytes()
        } else {
            return Err(Error::InvalidParams(
                "No authentication method provided".to_string(),
            ));
        };
        crypto::verify_integrity(&args.input, &key_material)?;
    }
    println!("✓ Integrity verified successfully for {}", args.input);
    Ok(())
}

fn sign(args: SignArgs) -> Result<()> {
    args.validate()?;
    let key_password =
        resolve_key_password(false, &args.key_password, "Password to unlock key: ")?;
    let (key_type, secret_key) =
        key::load_secret_key_material(&args.private_key, key_password.as_deref())?;
    if key_type != KeyType::Ed25519 {
        return Err(Error::InvalidParams(format!(
            "--private-key must reference an ed25519 private key, got {}",
            key_type.as_str()
        )));
    }
    let signature_file = signature::sign_file(&args.input, &secret_key)?;
    let output_path = args.output_path();
    signature::save_signature_file(&output_path, &signature_file)?;
    println!("Signature written to {}", output_path);
    println!(
        "Signer public key fingerprint (blake3): {}",
        signature_file.fingerprint_hex()
    );
    Ok(())
}

fn verify_signature(args: VerifySignatureArgs) -> Result<()> {
    let signature_file = signature::load_signature_file(&args.signature)?;
    let (key_type, public_key) = key::load_public_key_material(&args.public_key)?;
    if key_type != KeyType::Ed25519 {
        return Err(Error::InvalidParams(format!(
            "--public-key must reference an ed25519 public key, got {}",
            key_type.as_str()
        )));
    }
    signature::verify_file_signature(&args.input, &signature_file, &public_key)?;
    println!(
        "✓ Signature verified successfully for {} (signer fingerprint: {})",
        args.input,
        signature_file.fingerprint_hex()
    );
    Ok(())
}

fn cert_format(format: CertFormatArg) -> cert::CertFormat {
    match format {
        CertFormatArg::Pem => cert::CertFormat::Pem,
        CertFormatArg::Der => cert::CertFormat::Der,
    }
}

fn signature_hash(hash: Option<SignatureHashArg>) -> Option<cert::SignatureHash> {
    hash.map(|value| match value {
        SignatureHashArg::Sha256 => cert::SignatureHash::Sha256,
        SignatureHashArg::Sha384 => cert::SignatureHash::Sha384,
        SignatureHashArg::Sha512 => cert::SignatureHash::Sha512,
    })
}

fn cert_subject_options(args: &CertSubjectArgs) -> cert::SubjectOptions {
    cert::SubjectOptions {
        common_name: args.common_name.clone(),
        organization: args.organization.clone(),
        organizational_unit: args.organizational_unit.clone(),
        country: args.country.clone(),
        state: args.state.clone(),
        locality: args.locality.clone(),
        email: args.email.clone(),
    }
}

fn cert_san_options(args: &CertSanArgs) -> Vec<cert::SanOption> {
    let mut sans = Vec::new();
    sans.extend(args.san_dns.iter().cloned().map(cert::SanOption::Dns));
    sans.extend(args.san_ip.iter().cloned().map(cert::SanOption::Ip));
    sans.extend(args.san_uri.iter().cloned().map(cert::SanOption::Uri));
    sans.extend(args.san_email.iter().cloned().map(cert::SanOption::Email));
    sans
}

fn cert_key_usages(
    args: &CertExtensionArgs,
) -> Result<Vec<cert::KeyUsageOption>> {
    args.key_usage
        .iter()
        .map(|value| cert::KeyUsageOption::from_name(value.as_str()))
        .collect()
}

fn cert_extended_key_usages(
    args: &CertExtensionArgs,
) -> Result<Vec<cert::ExtendedKeyUsageOption>> {
    args.extended_key_usage
        .iter()
        .map(|value| cert::ExtendedKeyUsageOption::from_name(value.as_str()))
        .collect()
}

fn cert_custom_extensions(
    args: &CertExtensionArgs,
) -> Result<Vec<cert::CustomExtensionOption>> {
    args.custom_extension
        .iter()
        .map(|spec| cert::parse_custom_extension_spec(spec))
        .collect()
}

fn cert_options(
    subject: &CertSubjectArgs,
    san: &CertSanArgs,
    extensions: &CertExtensionArgs,
) -> Result<cert::CertificateOptions> {
    Ok(cert::CertificateOptions {
        subject: cert_subject_options(subject),
        sans: cert_san_options(san),
        key_usages: cert_key_usages(extensions)?,
        extended_key_usages: cert_extended_key_usages(extensions)?,
        is_ca: extensions.ca,
        path_len: extensions.path_len,
        crl_urls: extensions.crl_url.clone(),
        ocsp_url: extensions.ocsp_url.clone(),
        ca_issuer_url: extensions.ca_issuer_url.clone(),
        policy_oids: extensions.policy_oid.clone(),
        custom_extensions: cert_custom_extensions(extensions)?,
    })
}

fn issue_options(
    add_sans: &CertSanArgs,
    extensions: &CertExtensionArgs,
) -> Result<cert::IssueOptions> {
    Ok(cert::IssueOptions {
        add_sans: cert_san_options(add_sans),
        key_usages: cert_key_usages(extensions)?,
        extended_key_usages: cert_extended_key_usages(extensions)?,
        is_ca: extensions.ca,
        path_len: extensions.path_len,
        crl_urls: extensions.crl_url.clone(),
        ocsp_url: extensions.ocsp_url.clone(),
        ca_issuer_url: extensions.ca_issuer_url.clone(),
        policy_oids: extensions.policy_oid.clone(),
        custom_extensions: cert_custom_extensions(extensions)?,
    })
}

fn read_certificate_file(path: &str) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| Error::Certificate(format!("Unable to read '{path}': {e}")))
}

fn cert_command(args: CertArgs) -> Result<()> {
    match args.command {
        CertCommand::Csr(args) => cert_csr_command(args),
        CertCommand::SelfSigned(args) => cert_create(args, false),
        CertCommand::Ca(args) => match args.command {
            CaCommand::Create(args) => cert_create(args, true),
        },
        CertCommand::Issue(args) => cert_issue(args),
        CertCommand::Inspect(args) => cert_inspect(args),
        CertCommand::VerifyChain(args) => cert_verify_chain(args),
        CertCommand::Bundle(args) => cert_bundle(args),
        CertCommand::Convert(args) => cert_convert(args),
    }
}

fn cert_csr_command(args: CsrArgs) -> Result<()> {
    match args.command {
        CsrCommand::Generate(args) => cert_csr_generate(args),
        CsrCommand::Inspect(args) => cert_csr_inspect(args),
        CsrCommand::Verify(args) => cert_csr_verify(args),
    }
}

fn cert_csr_generate(args: CsrGenerateArgs) -> Result<()> {
    args.validate()?;
    let key_password =
        resolve_key_password(false, &args.key_password, "Password to unlock key: ")?;
    let (key_type, secret_key) =
        key::load_secret_key_material(&args.private_key, key_password.as_deref())?;
    let options = cert_options(&args.subject, &args.san, &args.extensions)?;
    let bytes = cert::generate_csr(
        key_type,
        &secret_key,
        &options,
        signature_hash(args.signature_hash),
        cert_format(args.format),
    )?;
    fs::write(&args.output, bytes)?;
    println!("CSR written to {}", args.output);
    Ok(())
}

fn cert_csr_inspect(args: CertInputArgs) -> Result<()> {
    let data = read_certificate_file(&args.input)?;
    print!("{}", cert::csr_info(&data)?);
    Ok(())
}

fn cert_csr_verify(args: CertInputArgs) -> Result<()> {
    let data = read_certificate_file(&args.input)?;
    cert::verify_csr(&data)?;
    println!("✓ CSR signature verified successfully for {}", args.input);
    Ok(())
}

fn cert_create(args: CertCreateArgs, force_ca: bool) -> Result<()> {
    args.validate(force_ca)?;
    let key_password =
        resolve_key_password(false, &args.key_password, "Password to unlock key: ")?;
    let (key_type, secret_key) =
        key::load_secret_key_material(&args.private_key, key_password.as_deref())?;
    let options = cert_options(&args.subject, &args.san, &args.extensions)?;
    let validity = cert::build_validity(
        args.validity.days,
        args.validity.not_before.as_deref(),
        args.validity.not_after.as_deref(),
    )?;
    let bytes = cert::create_self_signed(
        key_type,
        &secret_key,
        &options,
        force_ca,
        &validity,
        args.serial_sig.serial.as_deref(),
        signature_hash(args.serial_sig.signature_hash),
        cert_format(args.format),
    )?;
    fs::write(&args.output, bytes)?;
    println!(
        "{} written to {}",
        if force_ca {
            "CA certificate"
        } else {
            "Self-signed certificate"
        },
        args.output
    );
    Ok(())
}

fn cert_issue(args: IssueArgs) -> Result<()> {
    args.validate()?;
    let csr_bytes = read_certificate_file(&args.csr)?;
    let ca_cert_bytes = read_certificate_file(&args.ca_cert)?;
    let key_password =
        resolve_key_password(false, &args.key_password, "Password to unlock key: ")?;
    let (ca_key_type, ca_secret_key) =
        key::load_secret_key_material(&args.ca_key, key_password.as_deref())?;
    let options = issue_options(&args.add_sans, &args.extensions)?;
    let validity = cert::build_validity(
        args.validity.days,
        args.validity.not_before.as_deref(),
        args.validity.not_after.as_deref(),
    )?;
    let bytes = cert::issue_certificate(
        &csr_bytes,
        &ca_cert_bytes,
        ca_key_type,
        &ca_secret_key,
        &options,
        &validity,
        args.serial_sig.serial.as_deref(),
        signature_hash(args.serial_sig.signature_hash),
        cert_format(args.format),
    )?;
    fs::write(&args.output, bytes)?;
    println!("Certificate issued: {}", args.output);
    Ok(())
}

fn cert_inspect(args: CertInputArgs) -> Result<()> {
    let data = read_certificate_file(&args.input)?;
    print!("{}", cert::certificate_info(&data)?);
    Ok(())
}

fn cert_verify_chain(args: CertVerifyChainArgs) -> Result<()> {
    let leaf = read_certificate_file(&args.cert)?;
    let ca = read_certificate_file(&args.ca)?;
    let mut intermediates = Vec::with_capacity(args.intermediate.len());
    for path in &args.intermediate {
        intermediates.push(read_certificate_file(path)?);
    }
    cert::verify_certificate_chain(&leaf, &ca, &intermediates, args.ignore_validity)?;
    println!("✓ Certificate chain verified successfully for {}", args.cert);
    Ok(())
}

fn cert_bundle(args: CertBundleArgs) -> Result<()> {
    let leaf = read_certificate_file(&args.cert)?;
    let mut intermediates = Vec::with_capacity(args.intermediate.len());
    for path in &args.intermediate {
        intermediates.push(read_certificate_file(path)?);
    }
    let ca = match &args.ca {
        Some(path) => Some(read_certificate_file(path)?),
        None => None,
    };
    let bundle = cert::bundle_certificates(&leaf, &intermediates, ca.as_deref())?;
    fs::write(&args.output, bundle)?;
    println!("Certificate bundle written to {}", args.output);
    Ok(())
}

fn cert_convert(args: CertConvertArgs) -> Result<()> {
    let data = read_certificate_file(&args.input)?;
    let converted = cert::convert_certificate(&data, cert_format(args.format))?;
    fs::write(&args.output, converted)?;
    println!("Certificate converted: {} -> {}", args.input, args.output);
    Ok(())
}

fn benchmark(args: BenchmarkArgs) -> Result<()> {
    args.validate()?;

    println!(
        "tems-crypt {} benchmark - {} {} {}",
        VERSION, AUTHOR, WEBSITE, YEAR
    );
    println!("Algorithms: {}", args.algorithms);
    println!("Data size: {} MB", args.data_size / (1024 * 1024));
    println!("----------------------------------------");

    let algos: Vec<&str> = args
        .algorithms
        .split(',')
        .map(|algo| algo.trim())
        .collect();
    let results = crypto::run_benchmark(&algos, args.data_size)?;
    for result in results {
        if result.bytes_processed.is_some() {
            println!(
                "{}: {:?} for {} MB",
                result.label,
                result.duration,
                result.data_size / (1024 * 1024)
            );
        } else {
            println!("{}: {:?}", result.label, result.duration);
        }
    }

    Ok(())
}
