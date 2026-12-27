use crate::error::{Result, Error};
use std::fs::File;
use std::io::{Read, BufReader};
use sha2::Digest;
use base64::engine::Engine as _;
use base64::engine::general_purpose::STANDARD;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashResult {
    pub algorithm: String,
    pub digest: Vec<u8>,
}

impl HashResult {
    pub fn new(algorithm: impl Into<String>, digest: Vec<u8>) -> Self {
        Self {
            algorithm: algorithm.into(),
            digest,
        }
    }

    pub fn hex(&self) -> String {
        hex::encode(&self.digest)
    }

    pub fn base64(&self) -> String {
        STANDARD.encode(&self.digest)
    }

    pub fn format_text(&self, format: &str) -> Result<String> {
        match format {
            "hex" => Ok(self.hex()),
            "base64" => Ok(self.base64()),
            "json" => Ok(format!("\"{}\"", self.hex())),
            "raw" => Err(Error::InvalidParams(
                "raw binary hash output cannot be represented as text".to_string(),
            )),
            other => Err(Error::InvalidParams(format!(
                "unknown hash output format: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashOutput {
    Text(String),
    Raw(Vec<u8>),
}

// For a single algorithm in streaming mode
pub fn hash_reader_single<R: Read>(
    reader: &mut R,
    algorithm: &str,
    salt: &[u8],
    iterations: Option<u32>,
) -> Result<Vec<u8>> {
    match algorithm {
        "blake3" => {
            let mut hasher = blake3::Hasher::new();
            if !salt.is_empty() {
                hasher.update(salt);
            }
            
            let mut buffer = [0u8; 64 * 1024]; // 64KB buffer
            loop {
                let n = reader.read(&mut buffer)?;
                if n == 0 { break; }
                hasher.update(&buffer[..n]);
            }
            
            Ok(hasher.finalize().as_bytes().to_vec())
        }
        
        "sha256" => {
            let mut hasher = sha2::Sha256::new();
            if !salt.is_empty() {
                hasher.update(salt);
            }
            
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let n = reader.read(&mut buffer)?;
                if n == 0 { break; }
                hasher.update(&buffer[..n]);
            }
            
            Ok(hasher.finalize().to_vec())
        }
        
        "sha3-256" => {
            let mut hasher = sha3::Sha3_256::new();
            if !salt.is_empty() {
                hasher.update(salt);
            }
            
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let n = reader.read(&mut buffer)?;
                if n == 0 { break; }
                hasher.update(&buffer[..n]);
            }
            
            Ok(hasher.finalize().to_vec())
        }
        
        "sha3-512" => {
            let mut hasher = sha3::Sha3_512::new();
            if !salt.is_empty() {
                hasher.update(salt);
            }
            
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let n = reader.read(&mut buffer)?;
                if n == 0 { break; }
                hasher.update(&buffer[..n]);
            }
            
            Ok(hasher.finalize().to_vec())
        }
        
        "xxh3" => {
            use xxhash_rust::xxh3::Xxh3;
            let mut hasher = Xxh3::new();
            if !salt.is_empty() {
                hasher.update(salt);
            }
            
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let n = reader.read(&mut buffer)?;
                if n == 0 { break; }
                hasher.update(&buffer[..n]);
            }
            
            Ok(hasher.digest().to_le_bytes().to_vec())
        }
        
        "pbkdf2-sha256" => {
            // PBKDF2 needs all content in memory
            let mut data = Vec::new();
            reader.read_to_end(&mut data)?;
            
            use sha2::Sha256;
            use pbkdf2::pbkdf2_hmac;
            
            let iterations = iterations.unwrap_or(100_000);
            let mut output = vec![0u8; 32];
            pbkdf2_hmac::<Sha256>(&data, salt, iterations, &mut output);
            Ok(output)
        }
        
        _ => Err(Error::UnsupportedAlgorithm(algorithm.to_string())),
    }
}

// For multiple algorithms in streaming mode
pub fn hash_reader_streaming<R: Read>(
    reader: &mut R,
    algorithms: &[&str],
    salt: &[u8],
    iterations: Option<u32>,
) -> Result<Vec<(String, Vec<u8>)>> {
    let mut results = Vec::new();
    
    // For each algorithm that is not PBKDF2
    let mut regular_algos = Vec::new();
    let mut pbkdf2_requested = false;
    
    for &algo in algorithms {
        if algo == "pbkdf2-sha256" {
            pbkdf2_requested = true;
        } else {
            regular_algos.push(algo);
        }
    }
    
    if !regular_algos.is_empty() {
        // Create all hashers
        let mut hashers: Vec<Box<dyn Hasher>> = Vec::new();
        
        for &algo in &regular_algos {
            if let Some(hasher) = create_hasher(algo, salt)? {
                hashers.push(hasher);
            }
        }
        
        // Stream the content only once for all hashers
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buffer)?;
            if n == 0 { break; }
            
            for hasher in &mut hashers {
                hasher.update(&buffer[..n]);
            }
        }
        
        // Collect the results
        for mut hasher in hashers {
            results.push((hasher.name().to_string(), hasher.finalize()));
        }
    }
    
    // If PBKDF2 is requested, everything must be read
    if pbkdf2_requested {
        // For PBKDF2, all content is needed
        let mut data = Vec::new();
        reader.read_to_end(&mut data)?;
        
        use sha2::Sha256;
        use pbkdf2::pbkdf2_hmac;
        
        let iterations = iterations.unwrap_or(100_000);
        let mut output = vec![0u8; 32];
        pbkdf2_hmac::<Sha256>(&data, salt, iterations, &mut output);
        results.push(("pbkdf2-sha256".to_string(), output));
    }
    
    Ok(results)
}

// Trait to unify hashers
trait Hasher: Send {
    fn update(&mut self, data: &[u8]);
    fn finalize(&mut self) -> Vec<u8>;
    fn name(&self) -> &'static str;
}

// Implementations for each algorithm
struct Blake3Hasher(blake3::Hasher);

impl Hasher for Blake3Hasher {
    fn update(&mut self, data: &[u8]) { self.0.update(data); }
    fn finalize(&mut self) -> Vec<u8> { self.0.finalize().as_bytes().to_vec() }
    fn name(&self) -> &'static str { "blake3" }
}

struct Sha256Hasher(sha2::Sha256);

impl Hasher for Sha256Hasher {
    fn update(&mut self, data: &[u8]) { self.0.update(data); }
    fn finalize(&mut self) -> Vec<u8> { self.0.finalize_reset().to_vec() }
    fn name(&self) -> &'static str { "sha256" }
}

struct Sha3_256Hasher(sha3::Sha3_256);

impl Hasher for Sha3_256Hasher {
    fn update(&mut self, data: &[u8]) { self.0.update(data); }
    fn finalize(&mut self) -> Vec<u8> { self.0.finalize_reset().to_vec() }
    fn name(&self) -> &'static str { "sha3-256" }
}

struct Sha3_512Hasher(sha3::Sha3_512);

impl Hasher for Sha3_512Hasher {
    fn update(&mut self, data: &[u8]) { self.0.update(data); }
    fn finalize(&mut self) -> Vec<u8> { self.0.finalize_reset().to_vec() }
    fn name(&self) -> &'static str { "sha3-512" }
}

struct Xxh3Hasher(xxhash_rust::xxh3::Xxh3);

impl Hasher for Xxh3Hasher {
    fn update(&mut self, data: &[u8]) { self.0.update(data); }
    fn finalize(&mut self) -> Vec<u8> { self.0.digest().to_le_bytes().to_vec() }
    fn name(&self) -> &'static str { "xxh3" }
}

fn create_hasher(algo: &str, salt: &[u8]) -> Result<Option<Box<dyn Hasher>>> {
    match algo {
        "blake3" => {
            let mut hasher = blake3::Hasher::new();
            if !salt.is_empty() {
                hasher.update(salt);
            }
            Ok(Some(Box::new(Blake3Hasher(hasher))))
        }
        "sha256" => {
            let mut hasher = sha2::Sha256::new();
            if !salt.is_empty() {
                hasher.update(salt);
            }
            Ok(Some(Box::new(Sha256Hasher(hasher))))
        }
        "sha3-256" => {
            let mut hasher = sha3::Sha3_256::new();
            if !salt.is_empty() {
                hasher.update(salt);
            }
            Ok(Some(Box::new(Sha3_256Hasher(hasher))))
        }
        "sha3-512" => {
            let mut hasher = sha3::Sha3_512::new();
            if !salt.is_empty() {
                hasher.update(salt);
            }
            Ok(Some(Box::new(Sha3_512Hasher(hasher))))
        }
        "xxh3" => {
            let mut hasher = xxhash_rust::xxh3::Xxh3::new();
            if !salt.is_empty() {
                hasher.update(salt);
            }
            Ok(Some(Box::new(Xxh3Hasher(hasher))))
        }
        "pbkdf2-sha256" => Ok(None), // Handled separately
        _ => Err(Error::UnsupportedAlgorithm(algo.to_string())),
    }
}

pub fn hash_file(
    path: &str,
    algorithm: &str,
    salt: &[u8],
    iterations: Option<u32>,
) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    hash_reader_single(&mut reader, algorithm, salt, iterations)
}

pub fn hash_data(
    data: &[u8],
    algorithm: &str,
    salt: &[u8],
    iterations: Option<u32>,
) -> Result<Vec<u8>> {
    let mut reader = data;
    hash_reader_single(&mut reader, algorithm, salt, iterations)
}

pub fn hash_reader_single_result<R: Read>(
    reader: &mut R,
    algorithm: &str,
    salt: &[u8],
    iterations: Option<u32>,
) -> Result<HashResult> {
    Ok(HashResult::new(
        algorithm,
        hash_reader_single(reader, algorithm, salt, iterations)?,
    ))
}

pub fn hash_reader_streaming_results<R: Read>(
    reader: &mut R,
    algorithms: &[&str],
    salt: &[u8],
    iterations: Option<u32>,
) -> Result<Vec<HashResult>> {
    Ok(hash_reader_streaming(reader, algorithms, salt, iterations)?
        .into_iter()
        .map(|(algorithm, digest)| HashResult::new(algorithm, digest))
        .collect())
}

pub fn hash_file_result(
    path: &str,
    algorithm: &str,
    salt: &[u8],
    iterations: Option<u32>,
) -> Result<HashResult> {
    Ok(HashResult::new(
        algorithm,
        hash_file(path, algorithm, salt, iterations)?,
    ))
}

pub fn format_single_result(result: &HashResult, format: &str) -> Result<HashOutput> {
    match format {
        "raw" => Ok(HashOutput::Raw(result.digest.clone())),
        "json" => Ok(HashOutput::Text(format!(
            "{{\"{}\":\"{}\"}}",
            result.algorithm,
            result.hex()
        ))),
        "hex" | "base64" => Ok(HashOutput::Text(result.format_text(format)?)),
        other => Err(Error::InvalidParams(format!(
            "unknown hash output format: {other}"
        ))),
    }
}

pub fn format_multiple_results(results: &[HashResult], format: &str) -> Result<HashOutput> {
    match format {
        "raw" => {
            if results.len() == 1 {
                Ok(HashOutput::Raw(results[0].digest.clone()))
            } else {
                Err(Error::InvalidParams(
                    "raw format cannot be used with multiple hash algorithms".to_string(),
                ))
            }
        }
        "json" => {
            let mut json = String::from("{");
            for (index, result) in results.iter().enumerate() {
                if index > 0 {
                    json.push(',');
                }
                json.push_str(&format!(
                    "\"{}\":\"{}\"",
                    result.algorithm,
                    result.hex()
                ));
            }
            json.push('}');
            Ok(HashOutput::Text(json))
        }
        "hex" | "base64" => Ok(HashOutput::Text(
            results
                .iter()
                .map(|result| {
                    Ok(format!(
                        "{}:{}",
                        result.algorithm,
                        result.format_text(format)?
                    ))
                })
                .collect::<Result<Vec<_>>>()?
                .join(" "),
        )),
        other => Err(Error::InvalidParams(format!(
            "unknown hash output format: {other}"
        ))),
    }
}

pub fn verify_hash(actual: &[u8], expected: &str, format: &str) -> Result<()> {
    let expected_trimmed = expected.trim();
    let expected_bytes = match format {
        "hex" => hex::decode(expected_trimmed).map_err(|_| {
            Error::Hash(format!("Invalid hexadecimal hash value: '{expected_trimmed}'"))
        })?,
        "base64" => STANDARD.decode(expected_trimmed).map_err(|_| {
            Error::Hash(format!("Invalid base64 hash value: '{expected_trimmed}'"))
        })?,
        other => {
            return Err(Error::Hash(format!(
                "hash verification is only supported with hex or base64 format, not '{other}'"
            )))
        }
    };

    if actual == expected_bytes.as_slice() {
        Ok(())
    } else {
        let actual_hex = hex::encode(actual);
        let expected_hex = hex::encode(&expected_bytes);
        Err(Error::Hash(format!(
            "Hash mismatch: expected {expected_hex}, computed {actual_hex}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn raw_format_preserves_arbitrary_binary_digest() {
        let result = HashResult::new("test", vec![0x00, 0xff, 0x80, 0x0a]);
        match format_single_result(&result, "raw").unwrap() {
            HashOutput::Raw(bytes) => assert_eq!(bytes, vec![0x00, 0xff, 0x80, 0x0a]),
            HashOutput::Text(_) => panic!("expected raw output"),
        }
        let results = vec![result.clone(), HashResult::new("other", vec![1, 2])];
        assert!(format_multiple_results(&results, "raw").is_err());
    }

    #[test]
    fn json_format_is_complete_and_consistent() {
        let digest = vec![0xAB; 64];
        let result = HashResult::new("sha3-512", digest.clone());
        match format_single_result(&result, "json").unwrap() {
            HashOutput::Text(text) => {
                assert_eq!(text, format!("{{\"sha3-512\":\"{}\"}}", hex::encode(&digest)));
                assert!(!text.contains("..."));
            }
            HashOutput::Raw(_) => panic!("expected textual output"),
        }
        let multiple = vec![
            HashResult::new("blake3", vec![1, 2]),
            HashResult::new("sha256", vec![3, 4]),
        ];
        match format_multiple_results(&multiple, "json").unwrap() {
            HashOutput::Text(text) => {
                assert_eq!(text, "{\"blake3\":\"0102\",\"sha256\":\"0304\"}")
            }
            HashOutput::Raw(_) => panic!("expected textual output"),
        }
    }

    #[test]
    fn streaming_results_match_single_results() {
        let data = b"streaming hash test data";
        let mut single = Cursor::new(data.as_slice());
        let single_hashes: Vec<HashResult> = ["blake3", "sha256"]
            .iter()
            .map(|algorithm| {
                let mut reader = Cursor::new(data.as_slice());
                hash_reader_single_result(&mut reader, algorithm, b"salt", None).unwrap()
            })
            .collect();
        let mut multi = Cursor::new(data.as_slice());
        let multi_hashes =
            hash_reader_streaming_results(&mut multi, &["blake3", "sha256"], b"salt", None).unwrap();
        assert_eq!(single_hashes, multi_hashes);
        let _ = &mut single;
    }

    #[test]
    fn verify_hash_handles_hex_base64_and_rejects_other_formats() {
        let digest = vec![0xde, 0xad, 0xbe, 0xef];
        verify_hash(&digest, &hex::encode(&digest), "hex").unwrap();
        verify_hash(&digest, "3q2+7w==", "base64").unwrap();
        let hex_error = verify_hash(&digest, "00", "hex").unwrap_err();
        assert!(matches!(hex_error, Error::Hash(message) if message.contains("mismatch")));
        assert!(verify_hash(&digest, "zz", "hex").is_err());
        assert!(verify_hash(&digest, "not-base64", "base64").is_err());
        assert!(verify_hash(&digest, "deadbeef", "raw").is_err());
        assert!(verify_hash(&digest, "\"deadbeef\"", "json").is_err());
    }
}

