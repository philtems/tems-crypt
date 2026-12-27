# TEMS-CRYPT User Manual

> **Note:** this document is the old user manual for version 1.0.0 and is no longer up to date
> (`.tcrypt` v2 format, `TKEY` key container, default GUI mode, `--console`,
> certificates, signatures, etc.). See the current documentation in:
> - [`docs/USAGE.md`](docs/USAGE.md) — usage and commands;
> - [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) — architecture and development;
> - [`docs/ROADMAP.md`](docs/ROADMAP.md) — roadmap and progress.

**Version 1.0.0** \| **Website:** [https://www.tems.be](https://www.tems.be/)

## Table of Contents

1.  Introduction
2.  Commands Overview
3.  Encryption Command
4.  Decryption Command
5.  Hash Command
6.  Key Management
7.  File Information Command
8.  Integrity Verification
9.  Benchmark Command
10. Algorithms Reference
11. Usage Examples

## Introduction

**tems-crypt** is a comprehensive cryptographic tool for encrypting, compressing, and hashing files. It supports both symmetric and asymmetric encryption, multiple compression algorithms, various hash functions, and advanced key derivation functions (KDF). The application can process single files or entire directories recursively.

### Key Features

-   **Symmetric Encryption**: AES-256-GCM, ChaCha20-Poly1305
-   **Asymmetric Encryption**: X25519 (key exchange), Ed25519 (signatures), RSA-2048/4096
-   **Compression**: Gzip, Zstandard, LZMA2 (XZ)
-   **Hashing**: BLAKE3, SHA-256, SHA3-256, SHA3-512, xxHash3
-   **Key Derivation**: Argon2, PBKDF2
-   **Password/Key File Authentication**
-   **Directory Encryption/Decryption**
-   **File Metadata Preservation** (permissions, timestamps)

## Commands Overview


tems-crypt \<COMMAND\> \[OPTIONS\]

COMMANDS:

encrypt Encrypt a file or directory

decrypt Decrypt a file or directory

hash Calculate hash(es)

key Key management

info Display information about a .tcrypt file

verify Verify integrity

benchmark Run performance benchmarks

help Show help

version Show version information

## Encryption Command

### Syntax


tems-crypt encrypt -i \<input\> -o \<output\> \[OPTIONS\]

### Required Arguments

  -------------------------- ------------------------------------------------------------
  *-i, \--input \<path\>*    Input file or directory to encrypt
  *-o, \--output \<path\>*   Output file or directory (*.tcrypt* extension recommended)
  -------------------------- ------------------------------------------------------------

### Authentication Options

  ----------------------------- -----------------------------------------
  *-p, \--password \<pass\>*    Password (not recommended for scripts)
  *\--ask-password*             Securely prompt for password
  *\--password-file \<file\>*   Read password from file
  *\--password-env \<var\>*     Read password from environment variable
  *\--key-file \<file\>*        Use key file for encryption
  *\--key-stdin*                Read key from standard input
  ----------------------------- -----------------------------------------

### Encryption Algorithm Options

  ------------------------------ ----------------------------------------------------------
  *-s, \--symmetric \<algo\>*    Symmetric algorithm: *aes-256-gcm* (default), *chacha20*
  *-a, \--asymmetric \<algo\>*   Asymmetric algorithm: *x25519*, *ed25519*
  *\--recipient \<file\>*        Recipient\'s public key file (for asymmetric encryption)
  ------------------------------ ----------------------------------------------------------

### Compression Options

  ------------------------------- ---------------------------------------------------
  *-c, \--compression \<algo\>*   Compression: *gz*, *zstd*, *xz*, *none* (default)
  *\--compress-level \<n\>*       Compression level (1-19, default: 6)
  ------------------------------- ---------------------------------------------------

**Compression Level Notes:**

-   **Gzip (gz)**: Levels 1-9 (fastest to best compression)
-   **Zstandard (zstd)**: Levels 1-19 (higher = better compression, slower)
-   **XZ (xz)**: Levels 1-9 (highest compression ratio, slower)

### Key Derivation Options

  ---------------------------- ---------------------------------------------------------
  *\--kdf \<algo\>*            KDF: *argon2* (default), *pbkdf2*
  *\--kdf-params \<params\>*   KDF parameters (e.g., *\"m=19456,t=2,p=1\"* for Argon2)
  ---------------------------- ---------------------------------------------------------

### Integrity Options

  ------------------------- ----------------------------------------------------
  *\--integrity \<algo\>*   Integrity hash: *blake3* (default), *sha3*, *none*
  ------------------------- ----------------------------------------------------

### File Handling Options

  -------------------------- -----------------------------------------------------
  *\--preserve-mode*         Preserve file permissions (Unix only)
  *\--preserve-timestamps*   Preserve file modification times
  *\--remove-original*       Delete original file(s) after successful encryption
  *\--include-hidden*        Include hidden files (dot files) when recursing
  *\--progress*              Show encryption progress
  *-r, \--recursive*         Process directories recursively
  -------------------------- -----------------------------------------------------

### Directory Encryption Behavior

When encrypting a directory with *\--recursive*, tems-crypt:

1.  Recursively walks through all files in the directory
2.  Preserves the directory structure in the output location
3.  Encrypts each file individually with a *.tcrypt* extension
4.  Optionally preserves metadata and timestamps per file

## Decryption Command

### Syntax


tems-crypt decrypt -i \<input.tcrypt\> -o \<output\> \[OPTIONS\]

### Required Arguments

  -------------------------- -----------------------------------
  *-i, \--input \<path\>*    Input *.tcrypt* file or directory
  *-o, \--output \<path\>*   Output file or directory
  -------------------------- -----------------------------------

### Authentication Options

  ----------------------------- -----------------------------------------
  *-p, \--password \<pass\>*    Password
  *\--ask-password*             Securely prompt for password
  *\--password-file \<file\>*   Read password from file
  *\--password-env \<var\>*     Read password from environment variable
  *\--key-file \<file\>*        Use key file for decryption
  *\--key-stdin*                Read key from standard input
  *\--private-key \<file\>*     Private key for asymmetric decryption
  ----------------------------- -----------------------------------------

### Decryption Options

  ------------------------- ----------------------------------------------------------
  *\--no-decompress*        Do not automatically decompress (output compressed data)
  *\--verify-integrity*     Verify file integrity after decryption
  *\--restore-mode*         Restore original file permissions
  *\--restore-timestamps*   Restore original timestamps
  *\--remove-encrypted*     Delete encrypted file(s) after successful decryption
  *\--progress*             Show decryption progress
  *\--no-clobber*           Do not overwrite existing files
  ------------------------- ----------------------------------------------------------

## Hash Command

### Syntax


tems-crypt hash -i \<file\> \[OPTIONS\]

### Input Options

  ------------------------- ---------------------------------------------------------
  *-i, \--input \<file\>*   File to hash (use *-* or *\--stdin* for standard input)
  *\--stdin*                Read from standard input
  ------------------------- ---------------------------------------------------------

### Algorithm Options

  ----------------------------- ---------------------------------------------------------------------------------------
  *-a, \--algorithm \<algo\>*   Single algorithm: *blake3*, *sha256*, *sha3-256*, *sha3-512*, *xxh3*, *pbkdf2-sha256*
  *\--algorithms \<list\>*      Comma-separated list of algorithms (e.g., *blake3,sha256,xxh3*)
  ----------------------------- ---------------------------------------------------------------------------------------

### Output Options

  ------------------------ ---------------------------------------------------------
  *\--output \<file\>*     Write hash to file instead of stdout
  *\--format \<format\>*   Output format: *hex* (default), *base64*, *raw*, *json*
  ------------------------ ---------------------------------------------------------

### Salt and Iterations

  ------------------------- ------------------------------------------------
  *\--salt \<salt\>*        Salt value for keyed hashing
  *\--salt-file \<file\>*   Read salt from file
  *\--iterations \<n\>*     Iteration count (for PBKDF2, default: 100,000)
  ------------------------- ------------------------------------------------

### Verification

  --------------------- ------------------------------------
  *\--check \<hash\>*   Verify hash against expected value
  --------------------- ------------------------------------

### Recursive Options

  --------------------- -----------------------------------------
  *-r, \--recursive*    Hash all files in directory recursively
  *\--include-hidden*   Include hidden files when recursing
  --------------------- -----------------------------------------

### Available Hash Algorithms

  ----------------- ---------- ----------------------------------------
  *blake3*          256 bits   High-speed cryptographic hash, default
  *sha256*          256 bits   SHA-2 family, widely compatible
  *sha3-256*        256 bits   SHA-3 family, Keccak-based
  *sha3-512*        512 bits   SHA-3 family, larger output
  *xxh3*            64 bits    Non-cryptographic, extremely fast
  *pbkdf2-sha256*   256 bits   Password-based KDF, key stretching
  ----------------- ---------- ----------------------------------------

**Streaming Behavior:**\
Hash functions process data in 64 KB chunks, making them memory-efficient for large files (except PBKDF2, which requires the entire input in memory).

## Key Management

The *key* command provides comprehensive key generation and management capabilities.

### Generate Key

#### Syntax


tems-crypt key generate \[OPTIONS\]

#### Key Type Options

  -------------------- -------------------------------------------------------------------------------
  *\--type \<type\>*   *aes-128*, *aes-256*, *chacha20*, *x25519*, *ed25519*, *rsa-2048*, *rsa-4096*
  -------------------- -------------------------------------------------------------------------------

#### File Options

  ---------------------- -----------------------------------------------
  *\--output \<file\>*   Output file for private/secret key (required)
  *\--public \<file\>*   Output file for public key (asymmetric only)
  ---------------------- -----------------------------------------------

#### Format Options

  ------------------------ -----------------------------------------
  *\--format \<format\>*   *raw* (default), *pem*, *hex*, *base64*
  ------------------------ -----------------------------------------

#### Seed and Protection

  ------------------------------------ --------------------------------------------------------
  *\--seed-from-password \<phrase\>*   Generate key from seed phrase (deterministic)
  *\--encrypt*                         Protect the key with a password
  *\--ask-password*                    Prompt for password interactively
  *\--no-encrypt*                      Do not protect the key
  *\--permissions \<mode\>*            Set file permissions (e.g., *600* for read-write only)
  ------------------------------------ --------------------------------------------------------

#### Key Type Details

**Symmetric Keys:**

-   *aes-128*: 16 bytes (128 bits)
-   *aes-256*: 32 bytes (256 bits)
-   *chacha20*: 32 bytes (256 bits)

**Asymmetric Key Pairs:**

-   *x25519*: 32-byte private key + 32-byte public key (Elliptic Curve Diffie-Hellman)
-   *ed25519*: 32-byte private key + 32-byte public key (Edwards-curve Digital Signature Algorithm)
-   *rsa-2048*: 2048-bit RSA key pair (for legacy compatibility)
-   *rsa-4096*: 4096-bit RSA key pair (higher security, slower)

### Key Info

#### Syntax


tems-crypt key info \--key-file \<file\> \[\--verbose\]

Displays information about a key file:

-   File size
-   First bytes (with *\--verbose*)
-   Type detection based on length

### Key Fingerprint

#### Syntax


tems-crypt key fingerprint \--key-file \<file\> \[\--algorithm \<algo\>\]

Calculates a cryptographic fingerprint (hash) of the key.\
Default algorithm: *blake3*. Alternatives: *sha256*.

### Key Convert

#### Syntax


tems-crypt key convert \--input \<file\> \--output \<file\> \--from \<format\> \--to \<format\>

Converts keys between different encoding formats.

**Supported Formats:**

-   *raw*: Raw binary bytes
-   *hex*: Hexadecimal encoding (e.g., *deadbeef\...*)
-   *base64*: Base64 encoding
-   *pem*: PEM format with BEGIN/END markers

## File Information Command

### Syntax


tems-crypt info -i \<file.tcrypt\> \[\--verbose\]

Displays metadata from a *.tcrypt* encrypted file without decrypting the content.

### Information Displayed

  --------------- ----------------------------------------------
  Magic           File signature (*TCRYPT01*)
  Version         Format version (1)
  Created         Creation timestamp
  Algorithm       Encryption algorithm used
  Original size   Unencrypted file size
  Header size     Size of the metadata header
  Original name   Original filename
  Compression     Compression algorithm and level
  Recipients      Number of recipients (asymmetric encryption)
  --------------- ----------------------------------------------

With *\--verbose*:

-   Original hash values
-   Detailed recipient information

## Integrity Verification

### Syntax


tems-crypt verify -i \<file.tcrypt\> \--key-file \<file\>

Verifies the integrity of an encrypted file by:

1.  Reading the header and ciphertext
2.  Deriving the decryption key (requires key file)
3.  Decrypting the data
4.  Comparing the stored hash with the computed hash

**Exit codes:**

-   *0*: Integrity verified successfully
-   *1*: Verification failed or error occurred

## Benchmark Command

### Syntax


tems-crypt benchmark \[\--algorithms \<list\>\] \[\--data-size \<size\>\]

Runs performance benchmarks for cryptographic and hashing algorithms.

  -------------------------- ---------------------------------------------------------------------------
  *\--algorithms \<list\>*   Comma-separated list (default: *aes-256-gcm,chacha20,blake3,sha256,xxh3*)
  *\--data-size \<size\>*    Test data size in bytes (default: 104,857,600 = 100 MB)
  -------------------------- ---------------------------------------------------------------------------

### Example Output


tems-crypt 1.0.0 benchmark - Philippe TEMESI https://www.tems.be 2026

Algorithms: aes-256-gcm,chacha20,blake3,sha256,xxh3

Data size: 100 MB

\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--

AES-256-GCM: 245ms for 100 MB

ChaCha20: 312ms for 100 MB

BLAKE3: 89ms for 100 MB

SHA-256: 187ms for 100 MB

xxHash3: 45ms for 100 MB

## Algorithms Reference

### Symmetric Encryption Algorithms

  ----------------------- ---------- ---------- --------------- ------------------------------------
  **AES-256-GCM**         32 bytes   12 bytes   Built-in AEAD   Excellent, hardware acceleration
  **ChaCha20-Poly1305**   32 bytes   12 bytes   Built-in AEAD   Excellent on software-only systems
  ----------------------- ---------- ---------- --------------- ------------------------------------

**Selection Guide:**

-   Use **AES-256-GCM** for hardware-accelerated environments (most modern CPUs)
-   Use **ChaCha20-Poly1305** for embedded systems or where AES acceleration is unavailable

### Key Derivation Functions (KDF)

  ------------ --------------------------------------- ----------------------------------------------- ---------------------------
  **Argon2**   Memory (m), Time (t), Parallelism (p)   High (winner of Password Hashing Competition)   Password-based encryption
  **PBKDF2**   Iterations                              Moderate (resistant to brute-force)             Legacy compatibility
  ------------ --------------------------------------- ----------------------------------------------- ---------------------------

**Argon2 Parameters Format:** *\"m=19456,t=2,p=1\"*

-   *m*: Memory in KiB (higher = more resistant to GPU attacks)
-   *t*: Time iterations (higher = slower, more secure)
-   *p*: Parallelism threads

### Compression Algorithms

  ---------------------- ----------- ----------- -------------------------------------------
  **None**               0%          Fastest     Already compressed files (images, videos)
  **Gzip (gz)**          Moderate    Fast        General purpose, widely compatible
  **Zstandard (zstd)**   High        Very Fast   Modern compression, good balance
  **XZ (xz)**            Very High   Slow        Maximum compression, archives
  ---------------------- ----------- ----------- -------------------------------------------

**Compression Guideline:**

-   Text files, logs, source code: Use *zstd* or *xz*
-   Images (JPEG/PNG), videos, already compressed: Use *none*
-   Cross-platform compatibility: Use *gz*
-   Maximum size reduction: Use *xz* (but expect slower speeds)

### Hash Algorithms

  -------------- ----- ---------------- ----------------------
  **BLAKE3**     Yes   Very Fast        High (256 bits)
  **SHA-256**    Yes   Moderate         High (256 bits)
  **SHA3-256**   Yes   Moderate         High (256 bits)
  **SHA3-512**   Yes   Slower           Very High (512 bits)
  **xxHash3**    No    Extremely Fast   N/A (checksum only)
  -------------- ----- ---------------- ----------------------

**Selection Guide:**

-   **BLAKE3**: Default choice for integrity verification (fastest secure hash)
-   **SHA-256**: Standard choice for compatibility
-   **SHA3-512**: When larger output size is needed
-   **xxHash3**: Non-cryptographic checksums, data deduplication

## Usage Examples

### Basic File Encryption


\# Encrypt a file with password prompt

tems-crypt encrypt -i secret.txt -o secret.tcrypt \--ask-password

\# Encrypt with key file

tems-crypt encrypt -i document.pdf -o document.tcrypt \--key-file backup.key

\# Encrypt and delete original

tems-crypt encrypt -i photo.jpg -o photo.tcrypt \--key-file key.bin \--remove-original

### Encryption with Compression


\# Best compression (slow, smallest output)

tems-crypt encrypt -i largefile.dat -o large.tcrypt \--compression xz \--compress-level 9 \--ask-password

\# Fast compression with Zstandard

tems-crypt encrypt -i logs.txt -o logs.tcrypt \--compression zstd \--compress-level 3 \--ask-password

\# Standard Gzip compatibility

tems-crypt encrypt -i data.csv -o data.tcrypt \--compression gz \--ask-password

### Directory Encryption


\# Encrypt entire directory recursively

tems-crypt encrypt -i documents/ -o documents.tcrypt \--recursive \--ask-password

\# Encrypt directory with hidden files included

tems-crypt encrypt -i project/ -o project.tcrypt \--recursive \--include-hidden \--key-file key.bin

\# Encrypt directory and preserve metadata

tems-crypt encrypt -i backup/ -o backup.tcrypt \--recursive \--preserve-mode \--preserve-timestamps \--key-file key.bin

### Decryption


\# Decrypt a single file

tems-crypt decrypt -i secret.tcrypt -o secret.txt \--ask-password

\# Decrypt directory

tems-crypt decrypt -i documents.tcrypt -o documents/ \--key-file key.bin

\# Decrypt without overwriting existing files

tems-crypt decrypt -i data.tcrypt -o data.txt \--key-file key.bin \--no-clobber

\# Decrypt and verify integrity

tems-crypt decrypt -i important.tcrypt -o important.txt \--key-file key.bin \--verify-integrity \--progress

### Hashing


\# Single hash of a file

tems-crypt hash -i file.bin -a blake3

\# Multiple algorithms at once

tems-crypt hash -i document.pdf \--algorithms blake3,sha256,xxh3 \--format json

\# Hash from standard input

echo \"hello world\" \| tems-crypt hash \--stdin -a sha256

\# Verify a hash

tems-crypt hash -i file.txt -a sha256 \--check \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"

\# Hash with salt (for password verification)

tems-crypt hash -i password.txt -a pbkdf2-sha256 \--salt random_salt \--iterations 100000

### Key Generation


\# Generate AES-256 symmetric key (unprotected)

tems-crypt key generate \--type aes-256 \--output key.bin \--no-encrypt \--format raw

\# Generate password-protected key

tems-crypt key generate \--type chacha20 \--output secret.key \--encrypt \--ask-password

\# Generate Ed25519 key pair

tems-crypt key generate \--type ed25519 \--output private.pem \--public public.pem \--format pem

\# Generate RSA key pair

tems-crypt key generate \--type rsa-4096 \--output rsa-private.key \--public rsa-public.key \--format pem \--encrypt \--ask-password

\# Generate key from deterministic seed

tems-crypt key generate \--type aes-256 \--output key.bin \--seed-from-password \"my secure passphrase\" \--format hex

\# Generate key with strict permissions

tems-crypt key generate \--type aes-256 \--output key.bin \--permissions 600 \--no-encrypt

### Key Management Operations


\# Display key information

tems-crypt key info \--key-file key.bin \--verbose

\# Generate key fingerprint

tems-crypt key fingerprint \--key-file key.bin \--algorithm blake3

\# Convert key format from hex to base64

tems-crypt key convert \--input key.hex \--output key.b64 \--from hex \--to base64

\# Convert to PEM format

tems-crypt key convert \--input key.bin \--output key.pem \--from raw \--to pem

### File Information


\# Show basic info

tems-crypt info -i encrypted.tcrypt

\# Show detailed info

tems-crypt info -i encrypted.tcrypt \--verbose

### Integrity Verification


\# Verify encrypted file integrity

tems-crypt verify -i encrypted.tcrypt \--key-file key.bin

### Performance Benchmarking


\# Run default benchmarks

tems-crypt benchmark

\# Test specific algorithms with custom data size

tems-crypt benchmark \--algorithms aes-256-gcm,blake3 \--data-size 1048576000

\# Test all algorithms

tems-crypt benchmark \--algorithms aes-256-gcm,chacha20,blake3,sha256,sha3-256,sha3-512,xxh3 \--data-size 524288000

### Advanced Use Cases

#### Backup Automation Script


#!/bin/bash

\# Encrypt backup directory with timestamp

BACKUP_DIR=\"/home/user/documents\"

TIMESTAMP=\$(date +%Y%m%d\_%H%M%S)

OUTPUT=\"backup\_\${TIMESTAMP}.tcrypt\"

tems-crypt encrypt -i \"\$BACKUP_DIR\" -o \"\$OUTPUT\" \\

\--recursive \\

\--compression zstd \\

\--compress-level 3 \\

\--key-file /secure/backup.key \\

\--preserve-mode \\

\--preserve-timestamps \\

\--progress

echo \"Backup encrypted to \$OUTPUT\"

#### Multi-Recipient Encryption


\# First, generate recipient public keys

tems-crypt key generate \--type ed25519 \--output alice_private.pem \--public alice_public.pem

tems-crypt key generate \--type ed25519 \--output bob_private.pem \--public bob_public.pem

\# Encrypt for multiple recipients (see asymmetric option)

tems-crypt encrypt -i secret.txt -o secret.tcrypt \--asymmetric x25519 \--recipient alice_public.pem \--key-file bob_public.pem

#### Integrity Monitoring


\# Generate baseline hash database

find /important/files -type f -exec tems-crypt hash -i {} -a blake3 \\; \> baseline.txt

\# Later verify integrity

while IFS= read -r line; do

file=\$(echo \"\$line\" \| cut -d: -f1)

expected=\$(echo \"\$line\" \| cut -d: -f2)

tems-crypt hash -i \"\$file\" -a blake3 \--check \"\$expected\"

done \< baseline.txt

## Security Considerations

### Password Strength

-   Always use strong passwords (minimum 12 characters, mixed case, numbers, symbols)
-   Use key files for automation; never hardcode passwords in scripts
-   Consider using *\--ask-password* for interactive sessions

### Key Protection

-   Store private keys with restrictive permissions (*600* or *400*)
-   Use *\--encrypt* with a strong password for stored keys
-   Regular key rotation for sensitive data
-   XOR-based key encryption is simplistic; use AEAD for production security

### File Deletion

-   *\--remove-original* deletes files normally (not securely wiped)
-   Encrypted data may be recoverable from storage media
-   Use *shred* or secure deletion tools for highly sensitive data

### Metadata Leakage

-   Encrypted files preserve original size information
-   Timestamps may be preserved (disable with *\--no-preserve-timestamps*)
-   Filenames are encrypted but output filenames are visible

## File Format Specification

### TCRYPT File Structure


+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Magic (8 bytes) \| \"TCRYPT01\"

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Version (1 byte) \| 0x01

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Timestamp (16) \| Creation time

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Algorithm Len \| 4 bytes (u32)

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Algorithm Name \| Variable

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Salt Flag \| 1 byte (0/1)

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Salt (32 bytes) \| If flag set

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| IV (12 bytes) \| Initialization vector

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Auth Type \| 1 byte (0-3)

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Compression Flag \| 1 byte (0/1)

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Compression Data \| If flag set

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Original Size \| 8 bytes (u64)

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Name Flag \| 1 byte (0/1)

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Original Name \| If flag set

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

\| Encrypted Data \| Remainder of file

+\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\-\--+

## Troubleshooting

### Common Errors

  -------------------------- ------------------------------------ -------------------------------------
  *Invalid magic number*     File is not a valid *.tcrypt* file   Verify file extension and integrity
  *Authentication failed*    Incorrect password or key            Check credentials; verify key file
  *Integrity check failed*   File corruption or tampering         Restore from backup; verify source
  *Unsupported version*      File created with newer version      Update tems-crypt
  *Input is a directory*     Missing *\--recursive* flag          Add *-r* or *\--recursive* option
  -------------------------- ------------------------------------ -------------------------------------

### Performance Issues

**Slow encryption/decryption:**

-   Use faster encryption algorithm (*chacha20* on software-only systems)
-   Reduce compression level or disable compression
-   Use *\--progress* to identify bottlenecks
-   Consider using *xxh3* for integrity (non-cryptographic)

**High memory usage:**

-   Large directory encryption processes files sequentially
-   Each file\'s decompressed data is held in memory
-   For extremely large files (\>2GB), consider splitting

### 

### Recovery Notes

-   If decryption fails, verify the key file matches the encryption method
-   Password-protected keys require the exact same password used during generation
-   The *.tcrypt* file contains all necessary metadata (algorithm, salt, IV)
-   Without the correct key/password, data recovery is impossible

## Version History

**Version 1.0.0** (2026)

-   Initial release
-   Support for AES-256-GCM and ChaCha20-Poly1305
-   Compression (Gzip, Zstd, XZ)
-   Multiple hash algorithms
-   Directory encryption/decryption
-   Key management suite

## License and Contact

**Author:** Philippe TEMESI\
**Website:** [https://www.tems.be](https://www.tems.be/)
