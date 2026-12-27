use eframe::egui::{self, RichText, Ui};

use crate::gui::state::*;
use crate::gui::theme::*;
use crate::gui::tasks;
use crate::gui::{
    GuiApp, APP_AUTHOR, APP_NAME, APP_VERSION, APP_WEBSITE, APP_YEAR,
};

fn subject_ui(ui: &mut Ui, subject: &mut SubjectFields) {
    section(ui, "Certificate subject (DN)");
    text_field(ui, "Common name (CN)", &mut subject.common_name);
    text_field(ui, "Organization (O)", &mut subject.organization);
    text_field(ui, "Organizational unit (OU)", &mut subject.organizational_unit);
    text_field(ui, "Country (C)", &mut subject.country);
    text_field(ui, "State / province (ST)", &mut subject.state);
    text_field(ui, "Locality (L)", &mut subject.locality);
    text_field(ui, "Email", &mut subject.email);
}

fn san_ui(ui: &mut Ui, san: &mut SanFields) {
    section(ui, "Subject Alternative Names (one per line)");
    multiline_field(ui, "DNS", &mut san.dns, 2);
    multiline_field(ui, "IP addresses", &mut san.ip, 2);
    multiline_field(ui, "URI", &mut san.uri, 2);
    multiline_field(ui, "Emails", &mut san.email, 2);
}

fn extensions_ui(ui: &mut Ui, ext: &mut ExtensionFields, for_csr: bool) {
    section(ui, "Extensions");
    checkbox_list_fields(ui, "Key Usage", &mut ext.key_usage, CERT_KEY_USAGES);
    checkbox_list_fields(
        ui,
        "Extended Key Usage",
        &mut ext.extended_key_usage,
        CERT_EKUS,
    );
    ui.horizontal(|ui| {
        ui.checkbox(&mut ext.ca, "Certificate authority (CA:TRUE)");
        ui.label(RichText::new("Path length").color(NAVY));
        ui.add(egui::TextEdit::singleline(&mut ext.path_len).desired_width(70.0));
    });
    if !for_csr {
        multiline_field(ui, "CRL distribution points (URL, one per line)", &mut ext.crl_url, 2);
        text_field(ui, "OCSP URL (AIA)", &mut ext.ocsp_url);
        text_field(ui, "Issuer certificate URL (AIA)", &mut ext.ca_issuer_url);
        multiline_field(ui, "Policy OIDs (one per line)", &mut ext.policy_oid, 2);
        multiline_field(
            ui,
            "Custom extensions (OID:critical|noncritical:HEX_DER, one per line)",
            &mut ext.custom_extension,
            2,
        );
    }
}

fn validity_ui(ui: &mut Ui, validity: &mut ValidityFields, include_serial: bool) {
    section(ui, "Validity, serial and signature");
    ui.horizontal(|ui| {
        ui.label("Duration (days)");
        ui.add(egui::TextEdit::singleline(&mut validity.days).desired_width(80.0));
        ui.label("Start (YYYY-MM-DD or RFC3339)");
        ui.add(egui::TextEdit::singleline(&mut validity.not_before).desired_width(180.0));
    });
    ui.horizontal(|ui| {
        ui.label("End (optional)");
        ui.add(egui::TextEdit::singleline(&mut validity.not_after).desired_width(180.0));
        if include_serial {
            ui.label("Hex serial");
            ui.add(egui::TextEdit::singleline(&mut validity.serial).desired_width(160.0));
        }
    });
    combo_field(
        ui,
        "Signature hash",
        &mut validity.signature_hash,
        SIG_HASHES,
    );
}

fn benchmark_results_ui(ui: &mut Ui, results: &[crate::crypto::BenchmarkResult]) {
    section(ui, "Structured results");
    egui::Grid::new("benchmark-results-grid")
        .striped(true)
        .show(ui, |ui| {
            ui.label(RichText::new("Algorithm").strong().color(NAVY));
            ui.label(RichText::new("Label").strong().color(NAVY));
            ui.label(RichText::new("Duration").strong().color(NAVY));
            ui.label(RichText::new("Throughput").strong().color(NAVY));
            ui.end_row();
            for result in results {
                ui.label(&result.algorithm);
                ui.label(&result.label);
                ui.label(format!("{:?}", result.duration));
                ui.label(
                    result
                        .throughput_mb_per_sec()
                        .map(|v| format!("{v:.2} Mio/s"))
                        .unwrap_or_else(|| "—".to_string()),
                );
                ui.end_row();
            }
        });
}

enum KeysAction {
    Generate,
    Info,
    Fingerprint,
    Convert,
}

enum SignatureAction {
    Sign,
    Verify,
}

enum CertAction {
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

impl GuiApp {
    pub(crate) fn ui_encrypt(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        heading(ui, "Encrypt a file or directory");
        info_label(
            ui,
            "Password/KDF, symmetric key file, or one or more X25519/RSA/Kyber recipients.",
        );
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Input / output");
            path_field(ui, "Input", &mut self.encrypt.input, false);
            path_field(ui, "Output", &mut self.encrypt.output, false);
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Authentication");
            ui.horizontal_wrapped(|ui| {
                for option in [
                    AuthMethod::Password,
                    AuthMethod::PasswordFile,
                    AuthMethod::PasswordEnv,
                    AuthMethod::KeyFile,
                    AuthMethod::Recipients,
                ] {
                    ui.radio_value(&mut self.encrypt.auth_method, option, option.label());
                }
            });
            ui.separator();
            let method = self.encrypt.auth_method;
            match method {
                AuthMethod::Password => password_field(ui, "Password", &mut self.encrypt.password),
                AuthMethod::PasswordFile => path_field(
                    ui,
                    "File containing the password",
                    &mut self.encrypt.password_file,
                    false,
                ),
                AuthMethod::PasswordEnv => text_field(
                    ui,
                    "Environment variable",
                    &mut self.encrypt.password_env,
                ),
                AuthMethod::KeyFile => {
                    path_field(ui, "Key file", &mut self.encrypt.key_file, false);
                    password_field(
                        ui,
                        "Key password (if protected)",
                        &mut self.encrypt.key_password,
                    );
                }
                AuthMethod::Recipients => {
                    multiline_field(
                        ui,
                        "Recipient public keys (one path per line)",
                        &mut self.encrypt.recipients,
                        3,
                    );
                    combo_field(
                        ui,
                        "--asymmetric filter",
                        &mut self.encrypt.asymmetric_filter,
                        &["auto", "x25519", "rsa-2048", "rsa-4096"],
                    );
                    ui.checkbox(
                        &mut self.encrypt.kyber_hybrid,
                        "Legacy hybrid Kyber marker (requires a Kyber-768 recipient)",
                    );
                }
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Encryption and compression");
            combo_field(ui, "Symmetric algorithm", &mut self.encrypt.symmetric, SYMMETRIC_ALGOS);
            combo_field(ui, "Compression", &mut self.encrypt.compression, COMPRESSIONS);
            if self.encrypt.compression != "none" {
                let max = if self.encrypt.compression == "zstd" { 19 } else { 9 };
                ui.horizontal(|ui| {
                    ui.label("Compression level");
                    ui.add(egui::Slider::new(&mut self.encrypt.compress_level, 1..=max));
                });
            }
            combo_field(ui, "Integrity", &mut self.encrypt.integrity, INTEGRITIES);
            if matches!(
                self.encrypt.auth_method,
                AuthMethod::Password | AuthMethod::PasswordFile | AuthMethod::PasswordEnv
            ) {
                combo_field(ui, "KDF", &mut self.encrypt.kdf, KDFS);
                text_field(ui, "KDF parameters", &mut self.encrypt.kdf_params);
            } else if self.encrypt.auth_method == AuthMethod::KeyFile {
                info_label(
                    ui,
                    "Key file mode: the 32-byte key is used directly (no KDF).",
                );
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "File handling");
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.encrypt.preserve_mode, "Preserve permissions");
                ui.checkbox(&mut self.encrypt.preserve_timestamps, "Preserve timestamps");
                ui.checkbox(&mut self.encrypt.remove_original, "Delete original");
                ui.checkbox(&mut self.encrypt.include_hidden, "Include hidden files");
                ui.checkbox(&mut self.encrypt.recursive, "Recursive (directory)");
            });
            if self.encrypt.remove_original {
                ui.label(
                    RichText::new(
                        "Warning: the \"Delete original\" option erases source files after successful completion.",
                    )
                    .color(NAVY_DARK),
                );
            }
        });
        ui.add_space(10.0);
        let state = self.encrypt.clone();
        self.action_button(ui, ctx, "Encrypt", "Encryption", move || {
            tasks::encrypt_task(state)
        });
    }

    pub(crate) fn ui_decrypt(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        heading(ui, "Decrypt a file or .tcrypt directory");
        info_label(
            ui,
            "Password, symmetric key file, or X25519/RSA/Kyber private key for recipient files.",
        );
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Input / output");
            path_field(ui, "Input", &mut self.decrypt.input, false);
            path_field(ui, "Output", &mut self.decrypt.output, false);
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Authentication");
            ui.horizontal_wrapped(|ui| {
                for option in [
                    VerifyAuthMethod::Password,
                    VerifyAuthMethod::PasswordFile,
                    VerifyAuthMethod::PasswordEnv,
                    VerifyAuthMethod::KeyFile,
                    VerifyAuthMethod::PrivateKey,
                ] {
                    ui.radio_value(&mut self.decrypt.auth_method, option, option.label());
                }
            });
            ui.separator();
            let method = self.decrypt.auth_method;
            match method {
                VerifyAuthMethod::Password => password_field(ui, "Password", &mut self.decrypt.password),
                VerifyAuthMethod::PasswordFile => path_field(
                    ui,
                    "File containing the password",
                    &mut self.decrypt.password_file,
                    false,
                ),
                VerifyAuthMethod::PasswordEnv => text_field(
                    ui,
                    "Environment variable",
                    &mut self.decrypt.password_env,
                ),
                VerifyAuthMethod::KeyFile => {
                    path_field(ui, "Symmetric key file", &mut self.decrypt.key_file, false);
                    password_field(
                        ui,
                        "Key password (if protected)",
                        &mut self.decrypt.key_password,
                    );
                }
                VerifyAuthMethod::PrivateKey => {
                    path_field(ui, "Asymmetric private key", &mut self.decrypt.private_key, false);
                    password_field(
                        ui,
                        "Key password (if protected)",
                        &mut self.decrypt.key_password,
                    );
                }
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Options");
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut self.decrypt.no_decompress, "Do not decompress");
                ui.checkbox(&mut self.decrypt.verify_integrity, "Verify integrity");
                ui.checkbox(&mut self.decrypt.restore_mode, "Restore permissions");
                ui.checkbox(&mut self.decrypt.restore_timestamps, "Restore timestamps");
                ui.checkbox(&mut self.decrypt.remove_encrypted, "Delete encrypted file");
                ui.checkbox(&mut self.decrypt.no_clobber, "Do not overwrite (no-clobber)");
            });
        });
        ui.add_space(10.0);
        let state = self.decrypt.clone();
        self.action_button(ui, ctx, "Decrypt", "Decryption", move || {
            tasks::decrypt_task(state)
        });
    }

    pub(crate) fn ui_hash(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        heading(ui, "Compute hashes");
        info_label(
            ui,
            "One or more algorithms, hex/base64/json or raw binary output, salt and verification.",
        );
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Data source");
            ui.checkbox(&mut self.hash.use_text, "Hash the entered text (--stdin equivalent)");
            if self.hash.use_text {
                multiline_field(ui, "Text to hash", &mut self.hash.text_data, 4);
            } else {
                path_field(ui, "File or folder", &mut self.hash.input, false);
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut self.hash.recursive, "Recursive (folder)");
                    ui.checkbox(&mut self.hash.include_hidden, "Include hidden files");
                });
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Algorithms and output");
            checkbox_list_fields(ui, "Algorithms", &mut self.hash.algorithms, HASH_ALGOS);
            combo_field(ui, "Output format", &mut self.hash.format, HASH_FORMATS);
            path_field(ui, "Output file (optional)", &mut self.hash.output, false);
            text_field(ui, "Text salt (optional)", &mut self.hash.salt);
            path_field(ui, "Salt file (optional)", &mut self.hash.salt_file, false);
            text_field(ui, "PBKDF2 iterations (optional)", &mut self.hash.iterations);
            text_field(ui, "Expected hash (--check verification)", &mut self.hash.check);
        });
        ui.add_space(10.0);
        let state = self.hash.clone();
        self.action_button(ui, ctx, "Compute", "Hashing", move || tasks::hash_task(state));
    }

    pub(crate) fn ui_keys(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        heading(ui, "Key management and TKEY containers");
        info_label(
            ui,
            "RSA/ECDSA/Ed25519/X25519/Kyber generation, Argon2id + AES-GCM protection, raw/hex/base64/PEM formats.",
        );
        ui.add_space(8.0);
        let mut tab = self.keys.tab.unwrap_or(KeyTab::Generate);
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut tab, KeyTab::Generate, "Generate");
            ui.selectable_value(&mut tab, KeyTab::Info, "Information");
            ui.selectable_value(&mut tab, KeyTab::Fingerprint, "Fingerprint");
            ui.selectable_value(&mut tab, KeyTab::Convert, "Convert");
        });
        self.keys.tab = Some(tab);
        ui.separator();

        let action = card(ui, |ui| {
            let mut action = None;
            match tab {
                KeyTab::Generate => {
                    combo_field(ui, "Key type", &mut self.keys.generate.key_type, KEY_TYPES);
                    path_field(ui, "Output (private/symmetric key)", &mut self.keys.generate.output, false);
                    path_field(ui, "Public key (asymmetric, optional)", &mut self.keys.generate.public, false);
                    combo_field(ui, "Format", &mut self.keys.generate.format, KEY_FORMATS);
                    text_field(ui, "Deterministic seed (symmetric, optional)", &mut self.keys.generate.seed);
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.keys.generate.protect, "Protect with password (Argon2id + AES-GCM)");
                    });
                    if self.keys.generate.protect {
                        password_field(ui, "Protection password", &mut self.keys.generate.key_password);
                    }
                    text_field(ui, "Octal permissions (e.g. 600, optional)", &mut self.keys.generate.permissions);
                    if primary_button(ui, "Generate key").clicked() {
                        action = Some(KeysAction::Generate);
                    }
                }
                KeyTab::Info => {
                    path_field(ui, "Key file", &mut self.keys.info_key_file, false);
                    ui.checkbox(&mut self.keys.info_verbose, "Additional details (verbose)");
                    if primary_button(ui, "Show information").clicked() {
                        action = Some(KeysAction::Info);
                    }
                }
                KeyTab::Fingerprint => {
                    path_field(ui, "Key file", &mut self.keys.fingerprint_key_file, false);
                    combo_field(ui, "Algorithm", &mut self.keys.fingerprint_algorithm, FINGERPRINT_ALGOS);
                    password_field(ui, "Key password (if needed)", &mut self.keys.fingerprint_password);
                    if primary_button(ui, "Compute fingerprint").clicked() {
                        action = Some(KeysAction::Fingerprint);
                    }
                }
                KeyTab::Convert => {
                    path_field(ui, "Input file", &mut self.keys.convert_input, false);
                    path_field(ui, "Output file", &mut self.keys.convert_output, false);
                    combo_field(ui, "From", &mut self.keys.convert_from, KEY_FORMATS);
                    combo_field(ui, "To", &mut self.keys.convert_to, KEY_FORMATS);
                    if primary_button(ui, "Convert").clicked() {
                        action = Some(KeysAction::Convert);
                    }
                }
            }
            action
        });

        if let Some(action) = action {
            match action {
                KeysAction::Generate => {
                    let state = self.keys.generate.clone();
                    self.spawn_task(ctx, "Key generation", move || {
                        tasks::key_generate_task(state)
                    });
                }
                KeysAction::Info => {
                    let path = self.keys.info_key_file.clone();
                    let verbose = self.keys.info_verbose;
                    self.spawn_task(ctx, "Key information", move || {
                        tasks::key_info_task(path, verbose)
                    });
                }
                KeysAction::Fingerprint => {
                    let path = self.keys.fingerprint_key_file.clone();
                    let algorithm = self.keys.fingerprint_algorithm.clone();
                    let password = self.keys.fingerprint_password.clone();
                    self.spawn_task(ctx, "Key fingerprint", move || {
                        tasks::key_fingerprint_task(path, algorithm, password)
                    });
                }
                KeysAction::Convert => {
                    let state = self.keys.clone();
                    self.spawn_task(ctx, "Key conversion", move || {
                        tasks::key_convert_task(state)
                    });
                }
            }
        }
    }

    pub(crate) fn ui_info(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        heading(ui, "Inspect a .tcrypt file");
        info_label(ui, "Reads the v2 header without decrypting: algorithm, KDF, compression, hash, recipients, metadata.");
        ui.add_space(8.0);
        card(ui, |ui| {
            path_field(ui, "Fichier .tcrypt", &mut self.info.input, false);
            ui.checkbox(&mut self.info.verbose, "Additional details (verbose)");
        });
        ui.add_space(10.0);
        let state = self.info.clone();
        self.action_button(ui, ctx, "Inspect", "Inspect .tcrypt", move || {
            tasks::info_task(state)
        });
    }

    pub(crate) fn ui_verify(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        heading(ui, "Verify the integrity of a .tcrypt file");
        info_label(
            ui,
            "Compares the hash stored in the header with the decrypted content. Rejects files without a hash.",
        );
        ui.add_space(8.0);
        card(ui, |ui| {
            path_field(ui, "Fichier .tcrypt", &mut self.verify.input, false);
            section(ui, "Authentication");
            ui.horizontal_wrapped(|ui| {
                for option in [
                    VerifyAuthMethod::Password,
                    VerifyAuthMethod::PasswordFile,
                    VerifyAuthMethod::PasswordEnv,
                    VerifyAuthMethod::KeyFile,
                    VerifyAuthMethod::PrivateKey,
                ] {
                    ui.radio_value(&mut self.verify.auth_method, option, option.label());
                }
            });
            let method = self.verify.auth_method;
            match method {
                VerifyAuthMethod::Password => password_field(ui, "Password", &mut self.verify.password),
                VerifyAuthMethod::PasswordFile => path_field(
                    ui,
                    "Password file",
                    &mut self.verify.password_file,
                    false,
                ),
                VerifyAuthMethod::PasswordEnv => text_field(
                    ui,
                    "Environment variable",
                    &mut self.verify.password_env,
                ),
                VerifyAuthMethod::KeyFile => {
                    path_field(ui, "Symmetric key file", &mut self.verify.key_file, false);
                    password_field(
                        ui,
                        "Key password",
                        &mut self.verify.key_password,
                    );
                }
                VerifyAuthMethod::PrivateKey => {
                    path_field(ui, "Asymmetric private key", &mut self.verify.private_key, false);
                    password_field(
                        ui,
                        "Key password",
                        &mut self.verify.key_password,
                    );
                }
            }
        });
        ui.add_space(10.0);
        let state = self.verify.clone();
        self.action_button(ui, ctx, "Verify", "Integrity verification", move || {
            tasks::verify_task(state)
        });
    }

    pub(crate) fn ui_signature(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        heading(ui, "Sign or verify a detached Ed25519 signature");
        info_label(
            ui,
            "Versioned TSIG0001 .sig signature over a domain-separated BLAKE3 digest.",
        );
        ui.add_space(8.0);
        let mut tab = self.signature.tab;
        ui.horizontal(|ui| {
            ui.selectable_value(&mut tab, SignatureTab::Sign, "Sign");
            ui.selectable_value(&mut tab, SignatureTab::Verify, "Verify a signature");
        });
        self.signature.tab = tab;
        ui.separator();

        let action = card(ui, |ui| match tab {
            SignatureTab::Sign => {
                path_field(ui, "File to sign", &mut self.signature.sign_input, false);
                path_field(ui, "Ed25519 private key", &mut self.signature.sign_private_key, false);
                password_field(ui, "Key password", &mut self.signature.sign_key_password);
                path_field(
                    ui,
                    ".sig output (empty = <input>.sig)",
                    &mut self.signature.sign_output,
                    false,
                );
                if primary_button(ui, "Sign").clicked() {
                    Some(SignatureAction::Sign)
                } else {
                    None
                }
            }
            SignatureTab::Verify => {
                path_field(ui, "File to verify", &mut self.signature.verify_input, false);
                path_field(ui, ".sig file", &mut self.signature.verify_signature, false);
                path_field(ui, "Ed25519 public key", &mut self.signature.verify_public_key, false);
                if primary_button(ui, "Verify signature").clicked() {
                    Some(SignatureAction::Verify)
                } else {
                    None
                }
            }
        });

        if let Some(action) = action {
            match action {
                SignatureAction::Sign => {
                    let state = self.signature.clone();
                    self.spawn_task(ctx, "File signing", move || {
                        tasks::sign_task(state)
                    });
                }
                SignatureAction::Verify => {
                    let state = self.signature.clone();
                    self.spawn_task(ctx, "Signature verification", move || {
                        tasks::verify_signature_task(state)
                    });
                }
            }
        }
    }

    pub(crate) fn ui_certificates(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        heading(ui, "SSL/TLS certificates and CSRs");
        info_label(
            ui,
            "CSRs, self-signed certificates, CAs, issuance from CSR, inspection, chain verification, bundles and conversion.",
        );
        ui.add_space(8.0);
        let mut tab = self.cert.tab;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut tab, CertTab::CsrGenerate, "CSR generate");
            ui.selectable_value(&mut tab, CertTab::CsrInspect, "CSR inspect");
            ui.selectable_value(&mut tab, CertTab::CsrVerify, "CSR verify");
            ui.selectable_value(&mut tab, CertTab::SelfSigned, "Self-signed");
            ui.selectable_value(&mut tab, CertTab::CaCreate, "Create CA");
            ui.selectable_value(&mut tab, CertTab::Issue, "Issue");
            ui.selectable_value(&mut tab, CertTab::Inspect, "Inspect");
            ui.selectable_value(&mut tab, CertTab::VerifyChain, "Verify chain");
            ui.selectable_value(&mut tab, CertTab::Bundle, "Bundle");
            ui.selectable_value(&mut tab, CertTab::Convert, "Convert");
        });
        self.cert.tab = tab;
        ui.separator();

        let action = card(ui, |ui| {
            let mut action = None;
            match tab {
                CertTab::CsrGenerate => {
                    let form = &mut self.cert.csr_generate;
                    path_field(ui, "Private key", &mut form.private_key, false);
                    path_field(ui, "CSR output", &mut form.output, false);
                    combo_field(ui, "Format", &mut form.format, CERT_FORMATS);
                    password_field(ui, "Key password (if needed)", &mut form.key_password);
                    subject_ui(ui, &mut form.subject);
                    san_ui(ui, &mut form.san);
                    extensions_ui(ui, &mut form.extensions, true);
                    combo_field(ui, "Signature hash", &mut form.signature_hash, SIG_HASHES);
                    if primary_button(ui, "Generate CSR").clicked() {
                        action = Some(CertAction::CsrGenerate);
                    }
                }
                CertTab::CsrInspect | CertTab::CsrVerify => {
                    path_field(ui, "CSR file (PEM or DER)", &mut self.cert.input_path, false);
                    let label = if tab == CertTab::CsrInspect {
                        "Inspect CSR"
                    } else {
                        "Verify CSR signature"
                    };
                    if primary_button(ui, label).clicked() {
                        action = Some(if tab == CertTab::CsrInspect {
                            CertAction::CsrInspect
                        } else {
                            CertAction::CsrVerify
                        });
                    }
                }
                CertTab::SelfSigned => {
                    let form = &mut self.cert.self_signed;
                    path_field(ui, "Private key", &mut form.private_key, false);
                    path_field(ui, "Certificate output", &mut form.output, false);
                    combo_field(ui, "Format", &mut form.format, CERT_FORMATS);
                    password_field(ui, "Key password (if needed)", &mut form.key_password);
                    subject_ui(ui, &mut form.subject);
                    san_ui(ui, &mut form.san);
                    extensions_ui(ui, &mut form.extensions, false);
                    validity_ui(ui, &mut form.validity, true);
                    if primary_button(ui, "Create self-signed certificate").clicked() {
                        action = Some(CertAction::SelfSigned);
                    }
                }
                CertTab::CaCreate => {
                    let form = &mut self.cert.ca_create;
                    path_field(ui, "CA private key", &mut form.private_key, false);
                    path_field(ui, "CA certificate output", &mut form.output, false);
                    combo_field(ui, "Format", &mut form.format, CERT_FORMATS);
                    password_field(ui, "Key password (if needed)", &mut form.key_password);
                    subject_ui(ui, &mut form.subject);
                    san_ui(ui, &mut form.san);
                    extensions_ui(ui, &mut form.extensions, false);
                    info_label(
                        ui,
                        "The \"Create CA\" mode forces BasicConstraints CA:TRUE and the keyCertSign/cRLSign usages by default.",
                    );
                    validity_ui(ui, &mut form.validity, true);
                    if primary_button(ui, "Create CA").clicked() {
                        action = Some(CertAction::CaCreate);
                    }
                }
                CertTab::Issue => {
                    let form = &mut self.cert.issue;
                    path_field(ui, "CSR to sign", &mut form.csr, false);
                    path_field(ui, "CA certificate", &mut form.ca_cert, false);
                    path_field(ui, "CA private key", &mut form.ca_key, false);
                    password_field(ui, "CA key password", &mut form.key_password);
                    path_field(ui, "Certificate output", &mut form.output, false);
                    combo_field(ui, "Format", &mut form.format, CERT_FORMATS);
                    san_ui(ui, &mut form.add_san);
                    extensions_ui(ui, &mut form.extensions, false);
                    validity_ui(ui, &mut form.validity, true);
                    if primary_button(ui, "Issue certificate").clicked() {
                        action = Some(CertAction::Issue);
                    }
                }
                CertTab::Inspect => {
                    path_field(ui, "Certificate (PEM or DER)", &mut self.cert.inspect_path, false);
                    if primary_button(ui, "Inspect").clicked() {
                        action = Some(CertAction::Inspect);
                    }
                }
                CertTab::VerifyChain => {
                    path_field(ui, "Leaf certificate", &mut self.cert.verify_chain_cert, false);
                    multiline_field(
                        ui,
                        "Intermediates (one path per line, leaf → CA order)",
                        &mut self.cert.verify_chain_intermediates,
                        2,
                    );
                    path_field(ui, "Root CA certificate", &mut self.cert.verify_chain_ca, false);
                    ui.checkbox(
                        &mut self.cert.verify_chain_ignore_validity,
                        "Ignore validity dates",
                    );
                    if primary_button(ui, "Verify chain").clicked() {
                        action = Some(CertAction::VerifyChain);
                    }
                }
                CertTab::Bundle => {
                    path_field(ui, "Leaf certificate", &mut self.cert.bundle_cert, false);
                    multiline_field(
                        ui,
                        "Intermediates (one path per line)",
                        &mut self.cert.bundle_intermediates,
                        2,
                    );
                    path_field(ui, "CA certificate (optional)", &mut self.cert.bundle_ca, false);
                    path_field(ui, "PEM bundle output", &mut self.cert.bundle_output, false);
                    if primary_button(ui, "Create bundle").clicked() {
                        action = Some(CertAction::Bundle);
                    }
                }
                CertTab::Convert => {
                    path_field(ui, "Input certificate", &mut self.cert.convert_input, false);
                    path_field(ui, "Output certificate", &mut self.cert.convert_output, false);
                    combo_field(ui, "Output format", &mut self.cert.convert_format, CERT_FORMATS);
                    if primary_button(ui, "Convert").clicked() {
                        action = Some(CertAction::Convert);
                    }
                }
            }
            action
        });

        if let Some(action) = action {
            match action {
                CertAction::CsrGenerate => {
                    let state = self.cert.csr_generate.clone();
                    self.spawn_task(ctx, "CSR generation", move || {
                        tasks::csr_generate_task(state)
                    });
                }
                CertAction::CsrInspect => {
                    let path = self.cert.input_path.clone();
                    self.spawn_task(ctx, "CSR inspection", move || {
                        tasks::csr_inspect_task(path)
                    });
                }
                CertAction::CsrVerify => {
                    let path = self.cert.input_path.clone();
                    self.spawn_task(ctx, "CSR verification", move || {
                        tasks::csr_verify_task(path)
                    });
                }
                CertAction::SelfSigned => {
                    let state = self.cert.self_signed.clone();
                    self.spawn_task(ctx, "Self-signed certificate creation", move || {
                        tasks::cert_create_task(state, false)
                    });
                }
                CertAction::CaCreate => {
                    let state = self.cert.ca_create.clone();
                    self.spawn_task(ctx, "CA certificate creation", move || {
                        tasks::cert_create_task(state, true)
                    });
                }
                CertAction::Issue => {
                    let state = self.cert.issue.clone();
                    self.spawn_task(ctx, "Certificate issuance", move || {
                        tasks::cert_issue_task(state)
                    });
                }
                CertAction::Inspect => {
                    let path = self.cert.inspect_path.clone();
                    self.spawn_task(ctx, "Certificate inspection", move || {
                        tasks::cert_inspect_task(path)
                    });
                }
                CertAction::VerifyChain => {
                    let state = self.cert.clone();
                    self.spawn_task(ctx, "Chain verification", move || {
                        tasks::cert_verify_chain_task(state)
                    });
                }
                CertAction::Bundle => {
                    let state = self.cert.clone();
                    self.spawn_task(ctx, "PEM bundle creation", move || {
                        tasks::cert_bundle_task(state)
                    });
                }
                CertAction::Convert => {
                    let state = self.cert.clone();
                    self.spawn_task(ctx, "Certificate conversion", move || {
                        tasks::cert_convert_task(state)
                    });
                }
            }
        }
    }

    pub(crate) fn ui_benchmark(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        heading(ui, "Algorithm benchmark");
        info_label(
            ui,
            "Encryption, hashing and Kyber-768; structured results with duration and throughput.",
        );
        ui.add_space(8.0);
        card(ui, |ui| {
            checkbox_list_fields(ui, "Algorithms", &mut self.benchmark.algorithms, BENCH_ALGOS);
            text_field(ui, "Data size (bytes)", &mut self.benchmark.data_size);
        });
        ui.add_space(10.0);
        let state = self.benchmark.clone();
        self.action_button(ui, ctx, "Run benchmark", "Benchmark", move || {
            tasks::benchmark_task(state)
        });
        if let Some(results) = &self.benchmark.results {
            ui.add_space(10.0);
            card(ui, |ui| benchmark_results_ui(ui, results));
        }
    }

    pub(crate) fn ui_about(&mut self, ui: &mut Ui, _ctx: &egui::Context) {
        heading(ui, "About");
        info_label(ui, "Application information.");
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, APP_NAME);
            egui::Grid::new("about-grid")
                .num_columns(2)
                .spacing([16.0, 8.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Version").strong().color(NAVY));
                    ui.label(APP_VERSION);
                    ui.end_row();

                    ui.label(RichText::new("Year").strong().color(NAVY));
                    ui.label(APP_YEAR);
                    ui.end_row();

                    ui.label(RichText::new("Author").strong().color(NAVY));
                    ui.label(APP_AUTHOR);
                    ui.end_row();

                    ui.label(RichText::new("Website").strong().color(NAVY));
                    ui.hyperlink_to(APP_WEBSITE, APP_WEBSITE);
                    ui.end_row();
                });
        });
    }
}
