use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequest,
    CertificateSigningRequestParams, CrlDistributionPoint, CustomExtension, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType,
    SerialNumber,
};
use rustls_pki_types::{
    CertificateDer, CertificateSigningRequestDer, PrivatePkcs8KeyDer,
};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer;
use x509_parser::pem::parse_x509_pem;

use crate::error::{Error, Result};
use crate::keyfile::KeyType;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertFormat {
    Pem,
    Der,
}

impl CertFormat {
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "pem" => Ok(CertFormat::Pem),
            "der" => Ok(CertFormat::Der),
            other => Err(Error::Certificate(format!(
                "unknown certificate format '{other}'; expected pem or der"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureHash {
    Sha256,
    Sha384,
    Sha512,
}

impl SignatureHash {
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "sha256" => Ok(SignatureHash::Sha256),
            "sha384" => Ok(SignatureHash::Sha384),
            "sha512" => Ok(SignatureHash::Sha512),
            other => Err(Error::Certificate(format!(
                "unknown signature hash '{other}'; expected sha256, sha384 or sha512"
            ))),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SubjectOptions {
    pub common_name: Option<String>,
    pub organization: Option<String>,
    pub organizational_unit: Option<String>,
    pub country: Option<String>,
    pub state: Option<String>,
    pub locality: Option<String>,
    pub email: Option<String>,
}

impl SubjectOptions {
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

#[derive(Debug, Clone)]
pub enum SanOption {
    Dns(String),
    Ip(String),
    Uri(String),
    Email(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUsageOption {
    DigitalSignature,
    ContentCommitment,
    KeyEncipherment,
    DataEncipherment,
    KeyAgreement,
    KeyCertSign,
    CrlSign,
    EncipherOnly,
    DecipherOnly,
}

impl KeyUsageOption {
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "digital-signature" => Ok(KeyUsageOption::DigitalSignature),
            "content-commitment" | "non-repudiation" => Ok(KeyUsageOption::ContentCommitment),
            "key-encipherment" => Ok(KeyUsageOption::KeyEncipherment),
            "data-encipherment" => Ok(KeyUsageOption::DataEncipherment),
            "key-agreement" => Ok(KeyUsageOption::KeyAgreement),
            "key-cert-sign" => Ok(KeyUsageOption::KeyCertSign),
            "crl-sign" => Ok(KeyUsageOption::CrlSign),
            "encipher-only" => Ok(KeyUsageOption::EncipherOnly),
            "decipher-only" => Ok(KeyUsageOption::DecipherOnly),
            other => Err(Error::Certificate(format!(
                "unknown key usage '{other}'"
            ))),
        }
    }

    fn to_rcgen(self) -> KeyUsagePurpose {
        match self {
            KeyUsageOption::DigitalSignature => KeyUsagePurpose::DigitalSignature,
            KeyUsageOption::ContentCommitment => KeyUsagePurpose::ContentCommitment,
            KeyUsageOption::KeyEncipherment => KeyUsagePurpose::KeyEncipherment,
            KeyUsageOption::DataEncipherment => KeyUsagePurpose::DataEncipherment,
            KeyUsageOption::KeyAgreement => KeyUsagePurpose::KeyAgreement,
            KeyUsageOption::KeyCertSign => KeyUsagePurpose::KeyCertSign,
            KeyUsageOption::CrlSign => KeyUsagePurpose::CrlSign,
            KeyUsageOption::EncipherOnly => KeyUsagePurpose::EncipherOnly,
            KeyUsageOption::DecipherOnly => KeyUsagePurpose::DecipherOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendedKeyUsageOption {
    Any,
    ServerAuth,
    ClientAuth,
    CodeSigning,
    EmailProtection,
    TimeStamping,
    OcspSigning,
}

impl ExtendedKeyUsageOption {
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "any" => Ok(ExtendedKeyUsageOption::Any),
            "server-auth" => Ok(ExtendedKeyUsageOption::ServerAuth),
            "client-auth" => Ok(ExtendedKeyUsageOption::ClientAuth),
            "code-signing" => Ok(ExtendedKeyUsageOption::CodeSigning),
            "email-protection" => Ok(ExtendedKeyUsageOption::EmailProtection),
            "time-stamping" => Ok(ExtendedKeyUsageOption::TimeStamping),
            "ocsp-signing" => Ok(ExtendedKeyUsageOption::OcspSigning),
            other => Err(Error::Certificate(format!(
                "unknown extended key usage '{other}'"
            ))),
        }
    }

    fn to_rcgen(self) -> ExtendedKeyUsagePurpose {
        match self {
            ExtendedKeyUsageOption::Any => ExtendedKeyUsagePurpose::Any,
            ExtendedKeyUsageOption::ServerAuth => ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsageOption::ClientAuth => ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsageOption::CodeSigning => ExtendedKeyUsagePurpose::CodeSigning,
            ExtendedKeyUsageOption::EmailProtection => ExtendedKeyUsagePurpose::EmailProtection,
            ExtendedKeyUsageOption::TimeStamping => ExtendedKeyUsagePurpose::TimeStamping,
            ExtendedKeyUsageOption::OcspSigning => ExtendedKeyUsagePurpose::OcspSigning,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CustomExtensionOption {
    pub oid: String,
    pub critical: bool,
    pub der_hex: String,
}

#[derive(Debug, Clone, Default)]
pub struct CertificateOptions {
    pub subject: SubjectOptions,
    pub sans: Vec<SanOption>,
    pub key_usages: Vec<KeyUsageOption>,
    pub extended_key_usages: Vec<ExtendedKeyUsageOption>,
    pub is_ca: bool,
    pub path_len: Option<u8>,
    pub crl_urls: Vec<String>,
    pub ocsp_url: Option<String>,
    pub ca_issuer_url: Option<String>,
    pub policy_oids: Vec<String>,
    pub custom_extensions: Vec<CustomExtensionOption>,
}

#[derive(Debug, Clone)]
pub struct IssueOptions {
    pub add_sans: Vec<SanOption>,
    pub key_usages: Vec<KeyUsageOption>,
    pub extended_key_usages: Vec<ExtendedKeyUsageOption>,
    pub is_ca: bool,
    pub path_len: Option<u8>,
    pub crl_urls: Vec<String>,
    pub ocsp_url: Option<String>,
    pub ca_issuer_url: Option<String>,
    pub policy_oids: Vec<String>,
    pub custom_extensions: Vec<CustomExtensionOption>,
}

impl Default for IssueOptions {
    fn default() -> Self {
        Self {
            add_sans: Vec::new(),
            key_usages: Vec::new(),
            extended_key_usages: Vec::new(),
            is_ca: false,
            path_len: None,
            crl_urls: Vec::new(),
            ocsp_url: None,
            ca_issuer_url: None,
            policy_oids: Vec::new(),
            custom_extensions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Validity {
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

pub fn parse_certificate_time(input: &str) -> Result<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(input) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(date) = NaiveDate::parse_from_str(input, "%Y-%m-%d") {
        return date
            .and_hms_opt(0, 0, 0)
            .map(|dt| dt.and_utc())
            .ok_or_else(|| Error::Certificate(format!("invalid certificate date '{input}'")));
    }
    Err(Error::Certificate(format!(
        "invalid date/time '{input}'; expected YYYY-MM-DD or RFC3339"
    )))
}

pub fn build_validity(
    days: Option<u32>,
    not_before: Option<&str>,
    not_after: Option<&str>,
) -> Result<Validity> {
    if let Some(days) = days {
        if days == 0 {
            return Err(Error::Certificate(
                "--days must be greater than zero".to_string(),
            ));
        }
    }
    if days.is_some() && not_after.is_some() {
        return Err(Error::Certificate(
            "--days and --not-after are mutually exclusive".to_string(),
        ));
    }
    let not_before_dt = match not_before {
        Some(value) => parse_certificate_time(value)?,
        None => Utc::now(),
    };
    let not_after_dt = match not_after {
        Some(value) => parse_certificate_time(value)?,
        None => {
            let days = days.unwrap_or(365);
            not_before_dt + Duration::days(days as i64)
        }
    };
    if not_after_dt <= not_before_dt {
        return Err(Error::Certificate(
            "--not-after must be later than --not-before".to_string(),
        ));
    }
    Ok(Validity {
        not_before: not_before_dt,
        not_after: not_after_dt,
    })
}

fn to_offset_datetime(dt: DateTime<Utc>, field: &str) -> Result<time::OffsetDateTime> {
    time::OffsetDateTime::from_unix_timestamp(dt.timestamp())
        .map_err(|e| Error::Certificate(format!("invalid {field} timestamp: {e}")))
}

fn validate_options(options: &CertificateOptions, force_ca: bool) -> Result<()> {
    if options.subject.is_empty() && options.sans.is_empty() {
        return Err(Error::Certificate(
            "at least one subject field (for example --common-name) or a SAN is required"
                .to_string(),
        ));
    }
    if (options.is_ca || force_ca) && options.subject.common_name.is_none() {
        return Err(Error::Certificate(
            "--common-name is required for a CA certificate".to_string(),
        ));
    }
    if options.path_len.is_some() && !(options.is_ca || force_ca) {
        return Err(Error::Certificate(
            "--path-len requires --ca".to_string(),
        ));
    }
    Ok(())
}

fn ensure_csr_compatible(options: &CertificateOptions) -> Result<()> {
    if !options.crl_urls.is_empty()
        || options.ocsp_url.is_some()
        || options.ca_issuer_url.is_some()
        || !options.policy_oids.is_empty()
        || !options.custom_extensions.is_empty()
    {
        return Err(Error::Certificate(
            "CRL distribution points, AIA/OCSP, certificate policies and custom extensions are not supported in CSR requests; specify them when creating or issuing the certificate"
                .to_string(),
        ));
    }
    Ok(())
}

fn build_distinguished_name(subject: &SubjectOptions) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    if let Some(value) = &subject.country {
        dn.push(DnType::CountryName, value.clone());
    }
    if let Some(value) = &subject.state {
        dn.push(DnType::StateOrProvinceName, value.clone());
    }
    if let Some(value) = &subject.locality {
        dn.push(DnType::LocalityName, value.clone());
    }
    if let Some(value) = &subject.organization {
        dn.push(DnType::OrganizationName, value.clone());
    }
    if let Some(value) = &subject.organizational_unit {
        dn.push(DnType::OrganizationalUnitName, value.clone());
    }
    if let Some(value) = &subject.common_name {
        dn.push(DnType::CommonName, value.clone());
    }
    if let Some(value) = &subject.email {
        dn.push(
            DnType::CustomDnType(vec![1, 2, 840, 113549, 1, 9, 1]),
            value.clone(),
        );
    }
    dn
}

fn convert_san(san: &SanOption) -> Result<SanType> {
    match san {
        SanOption::Dns(value) => {
            let ia5 = value
                .as_str()
                .try_into()
                .map_err(|e| Error::Certificate(format!("invalid DNS SAN '{value}': {e}")))?;
            Ok(SanType::DnsName(ia5))
        }
        SanOption::Ip(value) => {
            let ip = IpAddr::from_str(value)
                .map_err(|_| Error::Certificate(format!("invalid IP SAN '{value}'")))?;
            Ok(SanType::IpAddress(ip))
        }
        SanOption::Uri(value) => {
            let ia5 = value
                .as_str()
                .try_into()
                .map_err(|e| Error::Certificate(format!("invalid URI SAN '{value}': {e}")))?;
            Ok(SanType::URI(ia5))
        }
        SanOption::Email(value) => {
            let ia5 = value
                .as_str()
                .try_into()
                .map_err(|e| Error::Certificate(format!("invalid email SAN '{value}': {e}")))?;
            Ok(SanType::Rfc822Name(ia5))
        }
    }
}

fn build_sans(sans: &[SanOption]) -> Result<Vec<SanType>> {
    sans.iter().map(convert_san).collect()
}

fn default_key_usages(is_ca: bool) -> Vec<KeyUsageOption> {
    if is_ca {
        vec![KeyUsageOption::KeyCertSign, KeyUsageOption::CrlSign]
    } else {
        vec![
            KeyUsageOption::DigitalSignature,
            KeyUsageOption::KeyEncipherment,
        ]
    }
}

fn apply_common_params(options: &CertificateOptions, force_ca: bool) -> Result<CertificateParams> {
    let is_ca = options.is_ca || force_ca;
    let mut params = CertificateParams::default();
    params.distinguished_name = build_distinguished_name(&options.subject);
    params.subject_alt_names = build_sans(&options.sans)?;
    params.is_ca = if is_ca {
        IsCa::Ca(match options.path_len {
            Some(limit) => BasicConstraints::Constrained(limit),
            None => BasicConstraints::Unconstrained,
        })
    } else {
        IsCa::ExplicitNoCa
    };
    let key_usages = if options.key_usages.is_empty() {
        default_key_usages(is_ca)
    } else {
        options.key_usages.clone()
    };
    params.key_usages = key_usages.into_iter().map(KeyUsageOption::to_rcgen).collect();
    let mut extended_key_usages = options.extended_key_usages.clone();
    if extended_key_usages.is_empty() && !is_ca {
        extended_key_usages.push(ExtendedKeyUsageOption::ServerAuth);
    }
    params.extended_key_usages = extended_key_usages
        .into_iter()
        .map(ExtendedKeyUsageOption::to_rcgen)
        .collect();
    Ok(params)
}

fn build_certificate_params(
    options: &CertificateOptions,
    validity: &Validity,
    serial: &[u8],
    force_ca: bool,
) -> Result<CertificateParams> {
    let mut params = apply_common_params(options, force_ca)?;
    let not_before = to_offset_datetime(validity.not_before, "--not-before")?;
    let not_after = to_offset_datetime(validity.not_after, "--not-after")?;
    if not_after <= not_before {
        return Err(Error::Certificate(
            "certificate not-after date must be later than not-before date".to_string(),
        ));
    }
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(SerialNumber::from_slice(serial));
    params.use_authority_key_identifier_extension = true;
    params.crl_distribution_points = options
        .crl_urls
        .iter()
        .map(|uri| CrlDistributionPoint {
            uris: vec![uri.clone()],
        })
        .collect();
    params.custom_extensions = build_custom_extensions(
        options.ocsp_url.as_ref(),
        options.ca_issuer_url.as_ref(),
        &options.policy_oids,
        &options.custom_extensions,
    )?;
    Ok(params)
}

fn build_csr_params(options: &CertificateOptions) -> Result<CertificateParams> {
    ensure_csr_compatible(options)?;
    let mut params = apply_common_params(options, false)?;
    params.serial_number = None;
    params.use_authority_key_identifier_extension = false;
    params.crl_distribution_points.clear();
    params.custom_extensions.clear();
    Ok(params)
}

pub fn validate_oid(oid: &str) -> Result<()> {
    parse_oid_components(oid).map(|_| ())
}

pub fn validate_serial_hex(input: &str) -> Result<()> {
    build_serial(Some(input)).map(|_| ())
}

pub fn parse_custom_extension_spec(spec: &str) -> Result<CustomExtensionOption> {
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    if parts.len() != 3 {
        return Err(Error::Certificate(format!(
            "invalid custom extension '{spec}'; expected OID:critical|noncritical:HEX_DER"
        )));
    }
    let oid = parts[0].trim();
    parse_oid_components(oid)?;
    let critical = match parts[1].trim() {
        "critical" | "true" => true,
        "noncritical" | "false" => false,
        other => {
            return Err(Error::Certificate(format!(
                "invalid custom extension criticality '{other}'; expected critical or noncritical"
            )))
        }
    };
    let hex_value = parts[2].trim().trim_start_matches("0x").trim_start_matches("0X");
    if hex_value.is_empty() {
        return Err(Error::Certificate(format!(
            "custom extension '{spec}' has empty DER content"
        )));
    }
    let content = hex::decode(hex_value).map_err(|e| {
        Error::Certificate(format!(
            "invalid DER hex in custom extension '{spec}': {e}"
        ))
    })?;
    if content.is_empty() {
        return Err(Error::Certificate(format!(
            "custom extension '{spec}' has empty DER content"
        )));
    }
    Ok(CustomExtensionOption {
        oid: oid.to_string(),
        critical,
        der_hex: hex_value.to_string(),
    })
}

fn parse_oid_components(oid: &str) -> Result<Vec<u64>> {
    let components: Vec<&str> = oid.split('.').collect();
    if components.len() < 2 {
        return Err(Error::Certificate(format!(
            "invalid OID '{oid}': expected at least two components"
        )));
    }
    let mut parsed = Vec::with_capacity(components.len());
    for part in components {
        if part.is_empty() {
            return Err(Error::Certificate(format!(
                "invalid OID '{oid}': empty component"
            )));
        }
        let value = part
            .parse::<u64>()
            .map_err(|_| Error::Certificate(format!("invalid OID component '{part}' in '{oid}'")))?;
        parsed.push(value);
    }
    if parsed[0] > 2 {
        return Err(Error::Certificate(format!(
            "invalid OID '{oid}': first component must be 0, 1 or 2"
        )));
    }
    if parsed[0] < 2 && parsed[1] >= 40 {
        return Err(Error::Certificate(format!(
            "invalid OID '{oid}': second component must be below 40 when first component is 0 or 1"
        )));
    }
    Ok(parsed)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else {
        let mut len_bytes = Vec::new();
        let mut value = len;
        while value > 0 {
            len_bytes.push((value & 0xff) as u8);
            value >>= 8;
        }
        len_bytes.reverse();
        out.push(0x80 | len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    out.extend_from_slice(content);
    out
}

fn encode_base128(mut value: u64) -> Vec<u8> {
    let mut bytes = vec![(value & 0x7f) as u8];
    value >>= 7;
    while value > 0 {
        bytes.push(0x80 | (value & 0x7f) as u8);
        value >>= 7;
    }
    bytes.reverse();
    bytes
}

fn encode_oid(oid: &str) -> Result<Vec<u8>> {
    let components = parse_oid_components(oid)?;
    let mut content = Vec::new();
    let first = components[0] * 40 + components[1];
    content.extend_from_slice(&encode_base128(first));
    for component in &components[2..] {
        content.extend_from_slice(&encode_base128(*component));
    }
    Ok(der_tlv(0x06, &content))
}

fn build_aia_extension(
    ocsp_url: Option<&String>,
    ca_issuer_url: Option<&String>,
) -> Result<Option<Vec<u8>>> {
    if ocsp_url.is_none() && ca_issuer_url.is_none() {
        return Ok(None);
    }
    let mut entries = Vec::new();
    if let Some(url) = ocsp_url {
        let mut value = encode_oid("1.3.6.1.5.5.7.48.1")?;
        value.extend_from_slice(&der_tlv(0x86, url.as_bytes()));
        entries.extend_from_slice(&der_tlv(0x30, &value));
    }
    if let Some(url) = ca_issuer_url {
        let mut value = encode_oid("1.3.6.1.5.5.7.48.2")?;
        value.extend_from_slice(&der_tlv(0x86, url.as_bytes()));
        entries.extend_from_slice(&der_tlv(0x30, &value));
    }
    Ok(Some(der_tlv(0x30, &entries)))
}

fn build_policies_extension(policy_oids: &[String]) -> Result<Option<Vec<u8>>> {
    if policy_oids.is_empty() {
        return Ok(None);
    }
    let mut entries = Vec::new();
    for oid in policy_oids {
        let oid_der = encode_oid(oid)?;
        entries.extend_from_slice(&der_tlv(0x30, &oid_der));
    }
    Ok(Some(der_tlv(0x30, &entries)))
}

fn build_custom_extensions(
    ocsp_url: Option<&String>,
    ca_issuer_url: Option<&String>,
    policy_oids: &[String],
    custom_extensions: &[CustomExtensionOption],
) -> Result<Vec<CustomExtension>> {
    let mut out = Vec::new();
    if let Some(content) = build_aia_extension(ocsp_url, ca_issuer_url)? {
        out.push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 1],
            content,
        ));
    }
    if let Some(content) = build_policies_extension(policy_oids)? {
        out.push(CustomExtension::from_oid_content(&[2, 5, 29, 32], content));
    }
    for custom in custom_extensions {
        let components = parse_oid_components(&custom.oid)?;
        let hex_value = custom
            .der_hex
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        let content = hex::decode(hex_value).map_err(|e| {
            Error::Certificate(format!(
                "invalid DER hex for custom extension '{}': {e}",
                custom.oid
            ))
        })?;
        if content.is_empty() {
            return Err(Error::Certificate(format!(
                "custom extension '{}' has empty DER content",
                custom.oid
            )));
        }
        let mut extension = CustomExtension::from_oid_content(&components, content);
        extension.set_criticality(custom.critical);
        out.push(extension);
    }
    Ok(out)
}

fn build_serial(serial_hex: Option<&str>) -> Result<Vec<u8>> {
    if let Some(serial_hex) = serial_hex {
        let value = serial_hex
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        if value.is_empty() {
            return Err(Error::Certificate(
                "--serial cannot be empty".to_string(),
            ));
        }
        let bytes = hex::decode(value).map_err(|e| {
            Error::Certificate(format!("invalid hexadecimal serial number '{serial_hex}': {e}"))
        })?;
        if bytes.is_empty() || bytes.iter().all(|&b| b == 0) {
            return Err(Error::Certificate(
                "certificate serial number must be non-zero".to_string(),
            ));
        }
        if bytes.len() > 20 {
            return Err(Error::Certificate(
                "certificate serial number cannot exceed 20 bytes (RFC 5280)".to_string(),
            ));
        }
        Ok(bytes)
    } else {
        let mut bytes = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
        bytes[0] &= 0x7f;
        if bytes.iter().all(|&b| b == 0) {
            bytes[15] = 1;
        }
        Ok(bytes.to_vec())
    }
}

fn ed25519_seed_to_pkcs8_der(secret: &[u8]) -> Result<Vec<u8>> {
    if secret.len() != 32 {
        return Err(Error::Certificate(format!(
            "invalid Ed25519 private key length: expected 32 bytes, got {}",
            secret.len()
        )));
    }
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(secret);
    Ok(der)
}

fn certificate_keypair(
    key_type: KeyType,
    secret: &[u8],
    signature_hash: Option<SignatureHash>,
) -> Result<KeyPair> {
    match key_type {
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
            let alg = match signature_hash.unwrap_or(SignatureHash::Sha256) {
                SignatureHash::Sha256 => &rcgen::PKCS_RSA_SHA256,
                SignatureHash::Sha384 => &rcgen::PKCS_RSA_SHA384,
                SignatureHash::Sha512 => &rcgen::PKCS_RSA_SHA512,
            };
            let pkcs8 = PrivatePkcs8KeyDer::from(secret);
            KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, alg)
                .map_err(|e| Error::Certificate(format!("invalid RSA private key: {e}")))
        }
        KeyType::EcdsaP256 => {
            if let Some(hash) = signature_hash {
                if hash != SignatureHash::Sha256 {
                    return Err(Error::Certificate(
                        "ECDSA P-256 certificates only support SHA-256 signatures".to_string(),
                    ));
                }
            }
            let pkcs8 = PrivatePkcs8KeyDer::from(secret);
            KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &rcgen::PKCS_ECDSA_P256_SHA256)
                .map_err(|e| Error::Certificate(format!("invalid ECDSA P-256 private key: {e}")))
        }
        KeyType::EcdsaP384 => {
            if let Some(hash) = signature_hash {
                if hash != SignatureHash::Sha384 {
                    return Err(Error::Certificate(
                        "ECDSA P-384 certificates only support SHA-384 signatures".to_string(),
                    ));
                }
            }
            let pkcs8 = PrivatePkcs8KeyDer::from(secret);
            KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &rcgen::PKCS_ECDSA_P384_SHA384)
                .map_err(|e| Error::Certificate(format!("invalid ECDSA P-384 private key: {e}")))
        }
        KeyType::Ed25519 => {
            if signature_hash.is_some() {
                return Err(Error::Certificate(
                    "Ed25519 uses its own fixed signature algorithm; do not specify --signature-hash"
                        .to_string(),
                ));
            }
            let pkcs8_bytes = ed25519_seed_to_pkcs8_der(secret)?;
            let pkcs8 = PrivatePkcs8KeyDer::from(pkcs8_bytes.as_slice());
            KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &rcgen::PKCS_ED25519)
                .map_err(|e| Error::Certificate(format!("invalid Ed25519 private key: {e}")))
        }
        other => Err(Error::Certificate(format!(
            "key type {} cannot be used for X.509 certificates; use RSA-2048/3072/4096, ECDSA P-256/P-384 or Ed25519",
            other.as_str()
        ))),
    }
}

pub fn encode_pem(label: &str, der: &[u8]) -> Vec<u8> {
    let encoded = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        der,
    );
    let mut out = String::new();
    out.push_str(&format!("-----BEGIN {}-----\n", label));
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {}-----\n", label));
    out.into_bytes()
}

pub fn decode_pem_or_der(data: &[u8]) -> Result<Vec<u8>> {
    let trimmed = data.trim_ascii_start();
    if trimmed.starts_with(b"-----BEGIN ") {
        let (_, pem) = parse_x509_pem(trimmed)
            .map_err(|e| Error::Certificate(format!("invalid PEM input: {e}")))?;
        Ok(pem.contents)
    } else {
        Ok(data.to_vec())
    }
}

pub fn encode_certificate(cert: &Certificate, format: CertFormat) -> Vec<u8> {
    match format {
        CertFormat::Pem => cert.pem().into_bytes(),
        CertFormat::Der => cert.der().as_ref().to_vec(),
    }
}

pub fn encode_csr(csr: &CertificateSigningRequest, format: CertFormat) -> Result<Vec<u8>> {
    match format {
        CertFormat::Pem => csr
            .pem()
            .map(|pem| pem.into_bytes())
            .map_err(|e| Error::Certificate(format!("CSR PEM encoding failed: {e}"))),
        CertFormat::Der => Ok(csr.der().as_ref().to_vec()),
    }
}

pub fn generate_csr(
    key_type: KeyType,
    secret_key: &[u8],
    options: &CertificateOptions,
    signature_hash: Option<SignatureHash>,
    format: CertFormat,
) -> Result<Vec<u8>> {
    validate_options(options, false)?;
    let key_pair = certificate_keypair(key_type, secret_key, signature_hash)?;
    let params = build_csr_params(options)?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| Error::Certificate(format!("CSR generation failed: {e}")))?;
    encode_csr(&csr, format)
}

pub fn create_self_signed(
    key_type: KeyType,
    secret_key: &[u8],
    options: &CertificateOptions,
    force_ca: bool,
    validity: &Validity,
    serial_hex: Option<&str>,
    signature_hash: Option<SignatureHash>,
    format: CertFormat,
) -> Result<Vec<u8>> {
    validate_options(options, force_ca)?;
    let key_pair = certificate_keypair(key_type, secret_key, signature_hash)?;
    let serial = build_serial(serial_hex)?;
    let params = build_certificate_params(options, validity, &serial, force_ca)?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| Error::Certificate(format!("self-signed certificate generation failed: {e}")))?;
    Ok(encode_certificate(&cert, format))
}

pub fn issue_certificate(
    csr_bytes: &[u8],
    ca_cert_bytes: &[u8],
    ca_key_type: KeyType,
    ca_secret_key: &[u8],
    options: &IssueOptions,
    validity: &Validity,
    serial_hex: Option<&str>,
    signature_hash: Option<SignatureHash>,
    format: CertFormat,
) -> Result<Vec<u8>> {
    if options.path_len.is_some() && !options.is_ca {
        return Err(Error::Certificate(
            "--path-len requires --ca when issuing a certificate".to_string(),
        ));
    }
    let csr_der = decode_pem_or_der(csr_bytes)?;
    let csr_der_ref = CertificateSigningRequestDer::from(csr_der.as_slice());
    let mut csr_params = CertificateSigningRequestParams::from_der(&csr_der_ref)
        .map_err(|e| Error::Certificate(format!("invalid CSR: {e}")))?;

    let extra_sans = build_sans(&options.add_sans)?;
    csr_params.params.subject_alt_names.extend(extra_sans);
    csr_params.params.not_before = to_offset_datetime(validity.not_before, "--not-before")?;
    csr_params.params.not_after = to_offset_datetime(validity.not_after, "--not-after")?;
    if csr_params.params.not_after <= csr_params.params.not_before {
        return Err(Error::Certificate(
            "certificate not-after date must be later than not-before date".to_string(),
        ));
    }
    let serial = build_serial(serial_hex)?;
    csr_params.params.serial_number = Some(SerialNumber::from_slice(&serial));
    csr_params.params.is_ca = if options.is_ca {
        IsCa::Ca(match options.path_len {
            Some(limit) => BasicConstraints::Constrained(limit),
            None => BasicConstraints::Unconstrained,
        })
    } else {
        IsCa::ExplicitNoCa
    };

    let key_usages = if !options.key_usages.is_empty() {
        options.key_usages.clone()
    } else if csr_params.params.key_usages.is_empty() {
        default_key_usages(options.is_ca)
    } else {
        Vec::new()
    };
    if !key_usages.is_empty() {
        csr_params.params.key_usages =
            key_usages.into_iter().map(KeyUsageOption::to_rcgen).collect();
    }
    let extended_key_usages = if !options.extended_key_usages.is_empty() {
        options.extended_key_usages.clone()
    } else if !options.is_ca && csr_params.params.extended_key_usages.is_empty() {
        vec![ExtendedKeyUsageOption::ServerAuth]
    } else {
        Vec::new()
    };
    if !extended_key_usages.is_empty() {
        csr_params.params.extended_key_usages = extended_key_usages
            .into_iter()
            .map(ExtendedKeyUsageOption::to_rcgen)
            .collect();
    }
    csr_params.params.use_authority_key_identifier_extension = true;
    csr_params.params.crl_distribution_points = options
        .crl_urls
        .iter()
        .map(|uri| CrlDistributionPoint {
            uris: vec![uri.clone()],
        })
        .collect();
    csr_params.params.custom_extensions.extend(build_custom_extensions(
        options.ocsp_url.as_ref(),
        options.ca_issuer_url.as_ref(),
        &options.policy_oids,
        &options.custom_extensions,
    )?);

    let ca_der = decode_pem_or_der(ca_cert_bytes)?;
    let ca_key_pair = certificate_keypair(ca_key_type, ca_secret_key, signature_hash)?;
    let ca_cert_ref = CertificateDer::from(ca_der.as_slice());
    let issuer = Issuer::from_ca_cert_der(&ca_cert_ref, ca_key_pair)
        .map_err(|e| Error::Certificate(format!("invalid CA certificate: {e}")))?;
    let cert = csr_params
        .signed_by(&issuer)
        .map_err(|e| Error::Certificate(format!("certificate issuance failed: {e}")))?;
    Ok(encode_certificate(&cert, format))
}

fn describe_oid(oid: &str) -> String {
    let name = match oid {
        "1.2.840.113549.1.1.1" => "rsaEncryption",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.2.1" => "id-ecPublicKey",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        _ => return oid.to_string(),
    };
    format!("{name} ({oid})")
}

fn format_general_name(name: &GeneralName<'_>) -> String {
    match name {
        GeneralName::DNSName(value) => format!("DNS:{}", value),
        GeneralName::RFC822Name(value) => format!("email:{}", value),
        GeneralName::URI(value) => format!("URI:{}", value),
        GeneralName::IPAddress(bytes) => {
            if bytes.len() == 4 {
                let ip = IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]]);
                format!("IP:{}", ip)
            } else if bytes.len() == 16 {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                format!("IP:{}", IpAddr::from(arr))
            } else {
                format!("IP:<invalid {} bytes>", bytes.len())
            }
        }
        GeneralName::DirectoryName(name) => format!("DirName:{}", name),
        GeneralName::RegisteredID(oid) => format!("RID:{}", oid),
        other => format!("{:?}", other),
    }
}

pub fn csr_info(csr_bytes: &[u8]) -> Result<String> {
    let der = decode_pem_or_der(csr_bytes)?;
    let (_, csr) = X509CertificationRequest::from_der(&der)
        .map_err(|e| Error::Certificate(format!("invalid CSR: {e}")))?;
    let mut report = String::new();
    report.push_str(&format!(
        "Subject: {}\n",
        csr.certification_request_info.subject
    ));
    report.push_str(&format!(
        "Public key algorithm: {}\n",
        describe_oid(
            &csr.certification_request_info
                .subject_pki
                .algorithm
                .algorithm
                .to_id_string()
        )
    ));
    report.push_str(&format!(
        "Signature algorithm: {}\n",
        describe_oid(&csr.signature_algorithm.algorithm.to_id_string())
    ));
    if let Some(extensions) = csr.requested_extensions() {
        for extension in extensions {
            match extension {
                ParsedExtension::SubjectAlternativeName(san) => {
                    let names = san
                        .general_names
                        .iter()
                        .map(format_general_name)
                        .collect::<Vec<_>>()
                        .join(", ");
                    report.push_str(&format!("SAN: {}\n", names));
                }
                ParsedExtension::KeyUsage(ku) => {
                    report.push_str(&format!("Key Usage: {}\n", format_ku_flags(ku)));
                }
                ParsedExtension::ExtendedKeyUsage(eku) => {
                    report.push_str(&format!(
                        "Extended Key Usage: {}\n",
                        format_eku_flags(eku)
                    ));
                }
                ParsedExtension::BasicConstraints(bc) => {
                    if bc.ca {
                        report.push_str(&format!(
                            "Basic Constraints: CA=true{}\n",
                            bc.path_len_constraint
                                .map(|v| format!(" pathlen={v}"))
                                .unwrap_or_default()
                        ));
                    } else {
                        report.push_str("Basic Constraints: CA=false\n");
                    }
                }
                _ => {}
            }
        }
    }
    Ok(report)
}

pub fn verify_csr(csr_bytes: &[u8]) -> Result<()> {
    let der = decode_pem_or_der(csr_bytes)?;
    let (_, csr) = X509CertificationRequest::from_der(&der)
        .map_err(|e| Error::Certificate(format!("invalid CSR: {e}")))?;
    csr.verify_signature()
        .map_err(|e| Error::Certificate(format!("CSR signature verification failed: {e}")))?;
    Ok(())
}

fn format_ku_flags(ku: &x509_parser::extensions::KeyUsage) -> String {
    let mut names = Vec::new();
    if ku.digital_signature() {
        names.push("digitalSignature");
    }
    if ku.non_repudiation() {
        names.push("contentCommitment");
    }
    if ku.key_encipherment() {
        names.push("keyEncipherment");
    }
    if ku.data_encipherment() {
        names.push("dataEncipherment");
    }
    if ku.key_agreement() {
        names.push("keyAgreement");
    }
    if ku.key_cert_sign() {
        names.push("keyCertSign");
    }
    if ku.crl_sign() {
        names.push("cRLSign");
    }
    if ku.encipher_only() {
        names.push("encipherOnly");
    }
    if ku.decipher_only() {
        names.push("decipherOnly");
    }
    names.join(", ")
}

fn format_eku_flags(eku: &x509_parser::extensions::ExtendedKeyUsage<'_>) -> String {
    let mut names = Vec::new();
    if eku.any {
        names.push("any".to_string());
    }
    if eku.server_auth {
        names.push("serverAuth".to_string());
    }
    if eku.client_auth {
        names.push("clientAuth".to_string());
    }
    if eku.code_signing {
        names.push("codeSigning".to_string());
    }
    if eku.email_protection {
        names.push("emailProtection".to_string());
    }
    if eku.time_stamping {
        names.push("timeStamping".to_string());
    }
    if eku.ocsp_signing {
        names.push("ocspSigning".to_string());
    }
    for oid in &eku.other {
        names.push(oid.to_id_string());
    }
    names.join(", ")
}

pub fn certificate_info(cert_bytes: &[u8]) -> Result<String> {
    let der = decode_pem_or_der(cert_bytes)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|e| Error::Certificate(format!("invalid certificate: {e}")))?;
    let mut report = String::new();
    report.push_str(&format!("Version: {}\n", cert.version()));
    report.push_str(&format!("Serial: {}\n", cert.raw_serial_as_string()));
    report.push_str(&format!("Subject: {}\n", cert.subject()));
    report.push_str(&format!("Issuer: {}\n", cert.issuer()));
    let nb = cert
        .validity()
        .not_before
        .to_rfc2822()
        .unwrap_or_else(|_| format!("{}", cert.validity().not_before));
    let na = cert
        .validity()
        .not_after
        .to_rfc2822()
        .unwrap_or_else(|_| format!("{}", cert.validity().not_after));
    report.push_str(&format!("Not Before: {}\n", nb));
    report.push_str(&format!("Not After: {}\n", na));
    report.push_str(&format!(
        "Public key algorithm: {}\n",
        describe_oid(&cert.public_key().algorithm.algorithm.to_id_string())
    ));
    report.push_str(&format!(
        "Signature algorithm: {}\n",
        describe_oid(&cert.signature_algorithm.algorithm.to_id_string())
    ));

    if let Ok(Some(bc)) = cert.basic_constraints() {
        if bc.value.ca {
            report.push_str(&format!(
                "Basic Constraints: CA=true{}\n",
                bc.value
                    .path_len_constraint
                    .map(|v| format!(" pathlen={v}"))
                    .unwrap_or_default()
            ));
        } else {
            report.push_str("Basic Constraints: CA=false\n");
        }
    }
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        let names = san
            .value
            .general_names
            .iter()
            .map(format_general_name)
            .collect::<Vec<_>>()
            .join(", ");
        if !names.is_empty() {
            report.push_str(&format!("SAN: {}\n", names));
        }
    }
    if let Ok(Some(ku)) = cert.key_usage() {
        report.push_str(&format!("Key Usage: {}\n", format_ku_flags(ku.value)));
    }
    if let Ok(Some(eku)) = cert.extended_key_usage() {
        report.push_str(&format!(
            "Extended Key Usage: {}\n",
            format_eku_flags(eku.value)
        ));
    }
    if !cert.extensions().is_empty() {
        report.push_str("Extensions:\n");
        for extension in cert.extensions() {
            report.push_str(&format!(
                "  {} (critical={})\n",
                extension.oid.to_id_string(),
                extension.critical
            ));
        }
    }
    Ok(report)
}

pub fn verify_certificate_chain(
    leaf_bytes: &[u8],
    ca_bytes: &[u8],
    intermediates: &[Vec<u8>],
    ignore_validity: bool,
) -> Result<()> {
    let mut chain = Vec::new();
    chain.push(decode_pem_or_der(leaf_bytes)?);
    for intermediate in intermediates {
        chain.push(decode_pem_or_der(intermediate)?);
    }
    chain.push(decode_pem_or_der(ca_bytes)?);

    for (index, der) in chain.iter().enumerate() {
        let (_, cert) = x509_parser::parse_x509_certificate(der)
            .map_err(|e| Error::Certificate(format!("invalid certificate at chain position {index}: {e}")))?;
        if !ignore_validity && !cert.validity().is_valid() {
            return Err(Error::Certificate(format!(
                "certificate '{}' is not currently valid ({} to {})",
                cert.subject(),
                cert.validity()
                    .not_before
                    .to_rfc2822()
                    .unwrap_or_else(|_| "?".to_string()),
                cert.validity()
                    .not_after
                    .to_rfc2822()
                    .unwrap_or_else(|_| "?".to_string())
            )));
        }
        if index + 1 < chain.len() {
            let (_, issuer) = x509_parser::parse_x509_certificate(&chain[index + 1])
                .map_err(|e| Error::Certificate(format!("invalid issuer certificate: {e}")))?;
            if !issuer.is_ca() {
                return Err(Error::Certificate(format!(
                    "issuer certificate '{}' is not a CA certificate",
                    issuer.subject()
                )));
            }
            if cert.issuer().to_string() != issuer.subject().to_string() {
                return Err(Error::Certificate(format!(
                    "certificate issuer '{}' does not match next certificate subject '{}'; check intermediate ordering",
                    cert.issuer(),
                    issuer.subject()
                )));
            }
            cert.verify_signature(Some(issuer.public_key()))
                .map_err(|e| {
                    Error::Certificate(format!(
                        "signature verification failed for certificate '{}': {e}",
                        cert.subject()
                    ))
                })?;
        } else {
            if !cert.is_ca() {
                return Err(Error::Certificate(format!(
                    "root certificate '{}' is not a CA certificate",
                    cert.subject()
                )));
            }
            if cert.subject().to_string() != cert.issuer().to_string() {
                return Err(Error::Certificate(format!(
                    "root certificate '{}' is not self-signed (issuer: '{}')",
                    cert.subject(),
                    cert.issuer()
                )));
            }
            cert.verify_signature(None).map_err(|e| {
                Error::Certificate(format!(
                    "root certificate self-signature verification failed: {e}"
                ))
            })?;
        }
    }
    Ok(())
}

pub fn convert_certificate(cert_bytes: &[u8], format: CertFormat) -> Result<Vec<u8>> {
    let der = decode_pem_or_der(cert_bytes)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|e| Error::Certificate(format!("invalid certificate: {e}")))?;
    let der = cert.as_raw();
    Ok(match format {
        CertFormat::Pem => encode_pem("CERTIFICATE", der),
        CertFormat::Der => der.to_vec(),
    })
}

pub fn bundle_certificates(
    leaf_bytes: &[u8],
    intermediates: &[Vec<u8>],
    ca_bytes: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let leaf_der = decode_pem_or_der(leaf_bytes)?;
    out.extend_from_slice(&encode_pem("CERTIFICATE", &leaf_der));
    for intermediate in intermediates {
        let der = decode_pem_or_der(intermediate)?;
        out.extend_from_slice(&encode_pem("CERTIFICATE", &der));
    }
    if let Some(ca) = ca_bytes {
        let der = decode_pem_or_der(ca)?;
        out.extend_from_slice(&encode_pem("CERTIFICATE", &der));
    }
    Ok(out)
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
            Self(std::env::temp_dir().join(format!(
                "tems-crypt-cert-test-{}-{}-{}",
                std::process::id(),
                unique,
                name
            )))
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

    fn generate_keypair(key_type: &str, priv_path: &TempPath, pub_path: &TempPath) {
        crate::key::generate_key(
            key_type,
            priv_path.str(),
            Some(pub_path.str()),
            "raw",
            None,
            None,
            true,
            None,
        )
        .unwrap();
    }

    fn web_options() -> CertificateOptions {
        CertificateOptions {
            subject: SubjectOptions {
                common_name: Some("www.example.test".to_string()),
                organization: Some("Example Org".to_string()),
                country: Some("BE".to_string()),
                ..Default::default()
            },
            sans: vec![
                SanOption::Dns("www.example.test".to_string()),
                SanOption::Dns("example.test".to_string()),
                SanOption::Ip("127.0.0.1".to_string()),
                SanOption::Uri("https://example.test/".to_string()),
                SanOption::Email("admin@example.test".to_string()),
            ],
            key_usages: vec![
                KeyUsageOption::DigitalSignature,
                KeyUsageOption::KeyEncipherment,
            ],
            extended_key_usages: vec![ExtendedKeyUsageOption::ServerAuth],
            ..Default::default()
        }
    }

    #[test]
    fn csr_self_signed_issue_and_chain_round_trip() {
        let ca_priv = TempPath::new("ca-priv");
        let ca_pub = TempPath::new("ca-pub");
        generate_keypair("ecdsa-p256", &ca_priv, &ca_pub);

        let (ca_type, ca_secret) = crate::key::load_secret_key_material(ca_priv.str(), None).unwrap();
        let ca_options = CertificateOptions {
            subject: SubjectOptions {
                common_name: Some("Test Root CA".to_string()),
                organization: Some("Example Org".to_string()),
                country: Some("BE".to_string()),
                ..Default::default()
            },
            is_ca: true,
            ..Default::default()
        };
        let validity = build_validity(Some(3650), None, None).unwrap();
        let ca_cert = create_self_signed(
            ca_type,
            &ca_secret,
            &ca_options,
            true,
            &validity,
            Some("01020304"),
            None,
            CertFormat::Pem,
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&ca_cert).contains("BEGIN CERTIFICATE"));
        let ca_info = certificate_info(&ca_cert).unwrap();
        assert!(ca_info.contains("CA=true"));
        assert!(ca_info.contains("CN=Test Root CA"));

        let leaf_priv = TempPath::new("leaf-priv");
        let leaf_pub = TempPath::new("leaf-pub");
        generate_keypair("ecdsa-p256", &leaf_priv, &leaf_pub);
        let (leaf_type, leaf_secret) = crate::key::load_secret_key_material(leaf_priv.str(), None).unwrap();

        let csr = generate_csr(
            leaf_type,
            &leaf_secret,
            &web_options(),
            None,
            CertFormat::Pem,
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&csr).contains("BEGIN CERTIFICATE REQUEST"));
        verify_csr(&csr).unwrap();
        let csr_info_text = csr_info(&csr).unwrap();
        assert!(csr_info_text.contains("www.example.test"));
        assert!(csr_info_text.contains("DNS:www.example.test"));
        assert!(csr_info_text.contains("IP:127.0.0.1"));

        let leaf_validity = build_validity(Some(365), None, None).unwrap();
        let leaf_cert = issue_certificate(
            &csr,
            &ca_cert,
            ca_type,
            &ca_secret,
            &IssueOptions::default(),
            &leaf_validity,
            Some("01020304"),
            None,
            CertFormat::Pem,
        )
        .unwrap();
        verify_certificate_chain(&leaf_cert, &ca_cert, &[], false).unwrap();
        let leaf_info = certificate_info(&leaf_cert).unwrap();
        assert!(leaf_info.contains("Subject: "));
        assert!(leaf_info.contains("DNS:www.example.test"));
        assert!(leaf_info.contains("serverAuth"));
        assert!(leaf_info.contains("Serial: 01:02:03:04"));

        let bundle = bundle_certificates(&leaf_cert, &[], Some(&ca_cert)).unwrap();
        let bundle_text = String::from_utf8_lossy(&bundle);
        assert_eq!(bundle_text.matches("BEGIN CERTIFICATE").count(), 2);

        let der_cert = convert_certificate(&leaf_cert, CertFormat::Der).unwrap();
        let pem_again = convert_certificate(&der_cert, CertFormat::Pem).unwrap();
        assert!(String::from_utf8_lossy(&pem_again).contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn ed25519_self_signed_and_certificate_extensions() {
        let priv_path = TempPath::new("ed-priv");
        let pub_path = TempPath::new("ed-pub");
        generate_keypair("ed25519", &priv_path, &pub_path);
        let (key_type, secret) = crate::key::load_secret_key_material(priv_path.str(), None).unwrap();

        let mut options = web_options();
        options.extended_key_usages = vec![
            ExtendedKeyUsageOption::ServerAuth,
            ExtendedKeyUsageOption::ClientAuth,
        ];
        options.crl_urls = vec!["http://crl.example.test/root.crl".to_string()];
        options.ocsp_url = Some("http://ocsp.example.test/".to_string());
        options.ca_issuer_url = Some("http://ca.example.test/root.crt".to_string());
        options.policy_oids = vec!["1.2.3.4.5".to_string()];
        options.custom_extensions = vec![parse_custom_extension_spec("1.2.3.4.99:noncritical:0500").unwrap()];

        let validity = build_validity(Some(30), None, None).unwrap();
        let cert = create_self_signed(
            key_type,
            &secret,
            &options,
            false,
            &validity,
            None,
            None,
            CertFormat::Der,
        )
        .unwrap();
        assert!(!cert.starts_with(b"-----BEGIN"));
        let info = certificate_info(&cert).unwrap();
        assert!(info.contains("serverAuth"));
        assert!(info.contains("clientAuth"));
        // Self-signed leaf cannot be used as root CA; verify_chain must reject chain ending in leaf.
        let ca_priv = TempPath::new("ed-ca-priv");
        let ca_pub = TempPath::new("ed-ca-pub");
        generate_keypair("ecdsa-p256", &ca_priv, &ca_pub);
        let (ca_type, ca_secret) = crate::key::load_secret_key_material(ca_priv.str(), None).unwrap();
        let ca_cert = create_self_signed(
            ca_type,
            &ca_secret,
            &CertificateOptions {
                subject: SubjectOptions {
                    common_name: Some("Ed Test CA".to_string()),
                    ..Default::default()
                },
                is_ca: true,
                ..Default::default()
            },
            true,
            &validity,
            None,
            None,
            CertFormat::Pem,
        )
        .unwrap();
        assert!(verify_certificate_chain(&cert, &ca_cert, &[], true).is_err());
    }

    #[test]
    fn rejects_invalid_csr_and_bad_dates() {
        let csr = b"not a csr";
        assert!(verify_csr(csr).is_err());
        assert!(build_validity(Some(0), None, None).is_err());
        assert!(build_validity(Some(10), None, Some("2030-01-01")).is_err());
        assert!(build_validity(None, Some("2030-01-02"), Some("2030-01-01")).is_err());
        assert!(parse_custom_extension_spec("1.2.3:bad:00").is_err());
        assert!(parse_custom_extension_spec("1.2.3:critical:zz").is_err());
    }
}
