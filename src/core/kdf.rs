use argon2::{Algorithm, Argon2, Params, Version};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;

use crate::error::{Error, Result};
use crate::header::KDFParams;

pub const DEFAULT_ARGON2_MEMORY: u32 = 19_456;
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 2;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 1;
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 100_000;
const DERIVED_KEY_LEN: usize = 32;

pub fn defaults_for(algo: &str) -> Result<KDFParams> {
    match algo {
        "argon2" => Ok(KDFParams {
            algorithm: "argon2".to_string(),
            memory: DEFAULT_ARGON2_MEMORY,
            iterations: DEFAULT_ARGON2_ITERATIONS,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }),
        "pbkdf2" => Ok(KDFParams {
            algorithm: "pbkdf2".to_string(),
            memory: 0,
            iterations: DEFAULT_PBKDF2_ITERATIONS,
            parallelism: 0,
        }),
        other => Err(Error::UnsupportedAlgorithm(other.to_string())),
    }
}

pub fn parse_params(algo: &str, raw_params: Option<&str>) -> Result<KDFParams> {
    let mut params = defaults_for(algo)?;
    let Some(raw) = raw_params else {
        return Ok(params);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(Error::InvalidParams(
            "KDF parameters cannot be empty".to_string(),
        ));
    }

    match algo {
        "argon2" => {
            let mut seen_m = false;
            let mut seen_t = false;
            let mut seen_p = false;
            for part in raw.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    return Err(Error::InvalidParams(
                        "empty entry in Argon2 parameters; expected m=...,t=...,p=..."
                            .to_string(),
                    ));
                }
                let (key, value) = part.split_once('=').ok_or_else(|| {
                    Error::InvalidParams(format!(
                        "invalid Argon2 parameter '{part}'; expected key=value"
                    ))
                })?;
                let value = value.trim();
                let parsed = value.parse::<u32>().map_err(|_| {
                    Error::InvalidParams(format!(
                        "invalid numeric value '{value}' for Argon2 parameter '{}'",
                        key.trim()
                    ))
                })?;
                if parsed == 0 {
                    return Err(Error::InvalidParams(format!(
                        "Argon2 parameter '{}' must be greater than zero",
                        key.trim()
                    )));
                }
                match key.trim() {
                    "m" | "memory" => {
                        if seen_m {
                            return Err(Error::InvalidParams(
                                "duplicate Argon2 parameter 'm'".to_string(),
                            ));
                        }
                        seen_m = true;
                        params.memory = parsed;
                    }
                    "t" | "time" => {
                        if seen_t {
                            return Err(Error::InvalidParams(
                                "duplicate Argon2 parameter 't'".to_string(),
                            ));
                        }
                        seen_t = true;
                        params.iterations = parsed;
                    }
                    "p" | "parallelism" => {
                        if seen_p {
                            return Err(Error::InvalidParams(
                                "duplicate Argon2 parameter 'p'".to_string(),
                            ));
                        }
                        seen_p = true;
                        params.parallelism = parsed;
                    }
                    other => {
                        return Err(Error::InvalidParams(format!(
                            "unknown Argon2 parameter '{other}'; expected m, t or p"
                        )))
                    }
                }
            }
            validate_argon2_params(&params)?;
            Ok(params)
        }
        "pbkdf2" => {
            let value = if let Some((key, value)) = raw.split_once('=') {
                if key.trim() != "iterations" {
                    return Err(Error::InvalidParams(format!(
                        "unknown PBKDF2 parameter '{}'; expected iterations=N",
                        key.trim()
                    )));
                }
                value.trim()
            } else {
                raw
            };
            let iterations = value.parse::<u32>().map_err(|_| {
                Error::InvalidParams(format!(
                    "invalid PBKDF2 iteration count '{value}'; expected a positive integer"
                ))
            })?;
            if iterations == 0 {
                return Err(Error::InvalidParams(
                    "PBKDF2 iteration count must be greater than zero".to_string(),
                ));
            }
            params.iterations = iterations;
            Ok(params)
        }
        other => Err(Error::UnsupportedAlgorithm(other.to_string())),
    }
}

pub fn validate_params(params: &KDFParams) -> Result<()> {
    match params.algorithm.as_str() {
        "argon2" => validate_argon2_params(params),
        "pbkdf2" => {
            if params.iterations == 0 {
                return Err(Error::InvalidFormat(
                    "invalid PBKDF2 parameters in header: iteration count is zero".to_string(),
                ));
            }
            Ok(())
        }
        other => Err(Error::UnsupportedAlgorithm(other.to_string())),
    }
}

fn validate_argon2_params(params: &KDFParams) -> Result<()> {
    Params::new(
        params.memory,
        params.iterations,
        params.parallelism,
        Some(DERIVED_KEY_LEN),
    )
    .map_err(|e| Error::InvalidParams(format!("invalid Argon2 parameters: {e}")))?;
    Ok(())
}

pub fn derive_key(password: &[u8], salt: &[u8], params: &KDFParams) -> Result<Vec<u8>> {
    validate_params(params)?;
    let mut key = vec![0u8; DERIVED_KEY_LEN];
    match params.algorithm.as_str() {
        "argon2" => {
            let argon_params = Params::new(
                params.memory,
                params.iterations,
                params.parallelism,
                Some(DERIVED_KEY_LEN),
            )
            .map_err(|e| Error::Crypto(format!("Argon2 parameter error: {e}")))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
            argon2
                .hash_password_into(password, salt, &mut key)
                .map_err(|e| Error::Crypto(format!("Argon2 key derivation failed: {e}")))?;
        }
        "pbkdf2" => {
            pbkdf2_hmac::<Sha256>(password, salt, params.iterations, &mut key);
        }
        other => return Err(Error::UnsupportedAlgorithm(other.to_string())),
    }
    Ok(key)
}

pub fn format_params(params: &KDFParams) -> String {
    if params.algorithm == "argon2" {
        format!(
            "m={},t={},p={}",
            params.memory, params.iterations, params.parallelism
        )
    } else {
        format!("iterations={}", params.iterations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_argon2_defaults_and_custom_params() {
        let defaults = parse_params("argon2", None).unwrap();
        assert_eq!(defaults.memory, DEFAULT_ARGON2_MEMORY);
        assert_eq!(defaults.iterations, DEFAULT_ARGON2_ITERATIONS);
        assert_eq!(defaults.parallelism, DEFAULT_ARGON2_PARALLELISM);

        let custom = parse_params("argon2", Some("m=4096,t=3,p=2")).unwrap();
        assert_eq!(custom.memory, 4096);
        assert_eq!(custom.iterations, 3);
        assert_eq!(custom.parallelism, 2);

        let partial = parse_params("argon2", Some("t=4")).unwrap();
        assert_eq!(partial.memory, DEFAULT_ARGON2_MEMORY);
        assert_eq!(partial.iterations, 4);
    }

    #[test]
    fn rejects_invalid_argon2_params() {
        assert!(parse_params("argon2", Some("m=4096,t=0,p=1")).is_err());
        assert!(parse_params("argon2", Some("m=4096,bad=1")).is_err());
        assert!(parse_params("argon2", Some("m=4096,m=8192")).is_err());
        assert!(parse_params("argon2", Some("not-a-pair")).is_err());
        // Invalid memory/parallelism combination rejected by Params validation.
        assert!(parse_params("argon2", Some("m=8,t=1,p=2")).is_err());
    }

    #[test]
    fn parses_pbkdf2_iterations() {
        let defaults = parse_params("pbkdf2", None).unwrap();
        assert_eq!(defaults.iterations, DEFAULT_PBKDF2_ITERATIONS);
        assert_eq!(parse_params("pbkdf2", Some("iterations=1000")).unwrap().iterations, 1000);
        assert_eq!(parse_params("pbkdf2", Some("1500")).unwrap().iterations, 1500);
        assert!(parse_params("pbkdf2", Some("iterations=0")).is_err());
        assert!(parse_params("pbkdf2", Some("t=2")).is_err());
        assert!(parse_params("pbkdf2", Some("abc")).is_err());
    }

    #[test]
    fn derives_deterministic_keys_per_algorithm_and_params() {
        let argon = parse_params("argon2", Some("m=1024,t=1,p=1")).unwrap();
        let a1 = derive_key(b"password", b"0123456789abcdef", &argon).unwrap();
        let a2 = derive_key(b"password", b"0123456789abcdef", &argon).unwrap();
        assert_eq!(a1, a2);
        assert_eq!(a1.len(), 32);

        let argon_other = parse_params("argon2", Some("m=2048,t=1,p=1")).unwrap();
        let a3 = derive_key(b"password", b"0123456789abcdef", &argon_other).unwrap();
        assert_ne!(a1, a3);

        let pbkdf2_params = parse_params("pbkdf2", Some("iterations=100")).unwrap();
        let p1 = derive_key(b"password", b"saltsaltsaltsalt", &pbkdf2_params).unwrap();
        let p2 = derive_key(b"password", b"saltsaltsaltsalt", &pbkdf2_params).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(p1.len(), 32);
        assert_ne!(p1, a1);
    }
}
