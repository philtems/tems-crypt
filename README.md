# TEMS-CRYPT

**Version 1.1.0**\
*Secure Encryption, Compression & Hashing*

Welcome to **tems-crypt**, a robust command-line tool designed to protect your files using state-of-the-art cryptography. Whether you need to encrypt a single secret document, archive an entire directory, verify a file's integrity, or prepare for future threats with post‑quantum algorithms, tems‑crypt gives you the power.

This manual focuses on *how* to use the application and *why* its algorithms work. You will not find installation or compilation instructions here --- only the art of cryptographic file management.

## 1. Quick Overview of Commands

  -------------------- ------------------------------------------
  *encrypt*            Encrypt a file or directory
  *decrypt*            Decrypt a *.tcrypt* file or directory
  *hash*               Compute cryptographic hashes
  *key*                Generate and manage keys
  *info*               Display metadata of an encrypted file
  *verify*             Check the integrity of an encrypted file
  *benchmark*          Measure performance of algorithms
  *help* / *version*   Show usage or version information
  -------------------- ------------------------------------------

## 2. Encryption & Decryption

### 2.1 Symmetric Encryption (Password or Key‑file)

**Use case:** You want to protect a file with a password you can remember.

**Algorithms available:**

-   *aes-256-gcm* (default) -- Authenticated encryption, very fast on modern CPUs.
-   *chacha20* -- Excellent for mobile or embedded devices, side‑channel resistant.

**Example -- encrypt a file with password prompt:**

tems-crypt encrypt -i secret.txt -o secret.tcrypt \--ask-password

**Example -- encrypt a whole directory recursively, preserving file permissions:**

tems-crypt encrypt -i documents/ -o backup.tcrypt \--recursive \--preserve-mode \--key-file my.key

**Example -- encrypt, compress with Zstandard, then delete the original:**

tems-crypt encrypt -i largefile.dat -o large.tcrypt \--compression zstd \--compress-level 12 \--remove-original \--ask-password

**Decrypting:**

tems-crypt decrypt -i secret.tcrypt -o restored.txt \--ask-password

### 2.2 Asymmetric Encryption (Public Key)

**Use case:** Someone sends you their public key, and you encrypt a file so that only they (with their private key) can decrypt it.

**Algorithms:**

-   *x25519* -- Elliptic curve Diffie‑Hellman, used for key exchange.
-   *ed25519* -- Digital signatures, also used for authentication.

**Example -- encrypt for a recipient using their public key:**

tems-crypt encrypt -i confidential.pdf -o for_alice.tcrypt \--asymmetric x25519 \--recipient alice_pub.key

**Decrypt with your private key:**

tems-crypt decrypt -i for_alice.tcrypt -o confidential.pdf \--private-key alice_priv.key

## 3. Post‑Quantum Cryptography (Kyber‑768)

### Why post‑quantum?

Today's encryption (RSA, ECC) is secure against classical computers. However, a future quantum computer could break them in minutes. Kyber is a **lattice‑based** algorithm that resists both classical and quantum attacks. tems‑crypt integrates **Kyber‑768** (NIST standard) in a **hybrid mode** together with a classical symmetric cipher.

### How hybrid Kyber encryption works

1.  The sender generates a random ephemeral key pair.
2.  Using the recipient's Kyber public key, the sender **encapsulates** a shared secret → produces a ciphertext (Kyber‑CT).
3.  That shared secret is mixed with a salt to derive a symmetric key.
4.  The actual file is encrypted with AES‑256‑GCM or ChaCha20 using that key.
5.  The Kyber ciphertext is stored alongside the encrypted data.

The recipient uses their Kyber **private key** to decapsulate the shared secret and recover the symmetric key.

### Example -- Kyber hybrid encryption (post‑quantum safe)

**1. Generate a Kyber key pair (PEM format for readability):**

tems-crypt key generate \--type kyber-768 \--output kyber_secret.pem \--public kyber_public.pem \--format pem

**2. Encrypt a file for post‑quantum security:**

tems-crypt encrypt -i topsecret.docx -o topsecret.tcrypt \--kyber-hybrid \--recipient-kyber kyber_public.pem \--symmetric aes-256-gcm

**3. Decrypt using the Kyber private key:**

tems-crypt decrypt -i topsecret.tcrypt -o topsecret.docx \--kyber-hybrid \--private-kyber kyber_secret.pem

> **Historical note:** Kyber was selected by NIST in 2022 as the primary key‑encapsulation mechanism (KEM) for post‑quantum standardization. Its security is based on the Module‑LWE problem, believed to be hard even for quantum computers.

## 4. Hashing & Integrity Verification

Hashes are **one‑way fingerprints** of your data. They do not encrypt -- they prove that a file has not been altered.

### Supported hash algorithms

  ------------ ---------- ---------------- ----------------------------------------
  *blake3*     256 bits   Very fast        Default, parallelizable, keyed hashing
  *sha256*     256 bits   Medium           Legacy compatibility
  *sha3-256*   256 bits   Medium           Modern sponge‑based standard
  *sha3-512*   512 bits   Slower           Highest security
  *xxh3*       64 bits    Extremely fast   Non‑cryptographic checksums
  ------------ ---------- ---------------- ----------------------------------------

> **History:** SHA‑2 (2001) replaced the broken SHA‑1. SHA‑3 (2015) introduced the Keccak sponge function. BLAKE3 (2020) is the fastest cryptographic hash, based on the ChaCha stream cipher.

### Examples

**Compute a simple BLAKE3 hash:**

tems-crypt hash -i document.pdf -a blake3

**Hash with multiple algorithms at once (streaming, no extra disk reads):**

tems-crypt hash -i large.iso \--algorithms blake3,sha256,xxh3 \--format json

**Hash from standard input (useful in pipelines):**

echo \"Hello world\" \| tems-crypt hash \--stdin -a sha3-512

**Verify a hash:**

tems-crypt hash -i file.txt -a sha256 \--check aabbccdd\... \# returns ✓ if matches

### Salted hashes (for passwords or key derivation)

You can add a salt to prevent rainbow table attacks:

tems-crypt hash -i secret.txt -a pbkdf2-sha256 \--salt my_salt.bin \--iterations 200000

## 5. Key Management

tems‑crypt can generate and convert many key types.

### Supported key types

  ------------- -------------------------------- -------------------------------
  *aes-128*     Symmetric encryption             128 bits
  *aes-256*     Symmetric encryption (default)   256 bits
  *chacha20*    Symmetric encryption             256‑bit key
  *x25519*      ECDH key exchange                256‑bit private
  *ed25519*     Digital signatures               256‑bit private
  *rsa-2048*    Legacy public key                Slow, but compatible
  *rsa-4096*    High security RSA                Very slow
  *kyber-768*   **Post‑quantum KEM**             Public 1184 B / Secret 2400 B
  ------------- -------------------------------- -------------------------------

### Key generation examples

**Generate a raw AES‑256 key (no password encryption):**

tems-crypt key generate \--type aes-256 \--output aes.key \--no-encrypt

**Generate an encrypted Ed25519 key (password protected):**

tems-crypt key generate \--type ed25519 \--output ed_priv.pem \--public ed_pub.pem \--format pem \--encrypt \--ask-password

**Generate a Kyber key with restrictive Unix permissions:**

tems-crypt key generate \--type kyber-768 \--output kyber_priv.key \--public kyber_pub.key \--permissions 600

### Key information & conversion

**Show metadata of a key file:**

tems-crypt key info \--key-file kyber_priv.key \--verbose

**Compute a key fingerprint (hash of the raw key material):**

tems-crypt key fingerprint \--key-file ed_priv.pem \--algorithm blake3

**Convert between formats (raw ↔ hex ↔ base64 ↔ PEM):**

tems-crypt key convert \--input aes_raw.key \--output aes_base64.txt \--from raw \--to base64

## 6. Compression

Before encryption, you can compress data to save space. tems‑crypt offers three algorithms:

  -------- ---------------- ------- --------------------------
  *gz*     Medium           Good    Compatibility (gzip)
  *zstd*   Very fast        Great   Modern, balanced
  *xz*     Slow             Best    Archival, high ratio
  *none*   No compression   --      Already compressed files
  -------- ---------------- ------- --------------------------

**Example -- compress with XZ level 9 before encryption:**

tems-crypt encrypt -i database.sql -o db.tcrypt \--compression xz \--compress-level 9 \--ask-password

During decryption, decompression is automatic unless you use *\--no-decompress*.

## 7. Key Derivation Functions (KDF)

When you encrypt with a **password** (not a raw key), the password must be transformed into a strong cryptographic key. tems‑crypt uses:

-   **Argon2** (default) -- winner of the Password Hashing Competition (2015), resistant to GPU attacks.
-   **PBKDF2** -- older standard (PKCS #5), still useful for compatibility.

**Argon2 parameters** *m=memory (KB), t=iterations, p=parallelism*:

tems-crypt encrypt -i file.txt -o file.tcrypt \--kdf argon2 \--kdf-params \"m=19456,t=2,p=1\" \--ask-password

> **History:** Argon2 was designed by crypto experts (Biryukov, Dinu, Khovratovich) and became the official KDF recommendation by IETF in 2021.

## 8. Inspecting Encrypted Files (the *info* command)

Without decrypting, you can read the metadata of a *.tcrypt* file:

tems-crypt info -i secret.tcrypt \--verbose

Output includes:

-   Algorithm used
-   Compression details
-   Original file name and size
-   Creation timestamp
-   Whether a hash is stored for integrity

## 9. Verifying Integrity

If an encrypted file was stored with an integrity hash (default is BLAKE3), you can verify it without full decryption:

tems-crypt verify -i secret.tcrypt \--key-file my.key

If the hash matches, you will see: *✓ Integrity verified successfully*.

This protects against accidental corruption or tampering.

## 10. Performance Benchmarking

Curious about how fast AES‑256‑GCM runs on your machine versus ChaCha20? Run the built‑in benchmark:

tems-crypt benchmark \--algorithms aes-256-gcm,chacha20,blake3,sha256,xxh3,kyber-768 \--data-size 500000000 \# 500 MB

The tool will output the time taken for each operation, helping you choose the right algorithm for your hardware.

## Appendix -- Algorithm Rationale & History

  ------------------- ------ -------------------------------------------------------------------------
  AES‑GCM             2007   Authenticated encryption (AEAD), hardware acceleration on x86 (AES‑NI).
  ChaCha20‑Poly1305   2014   Constant‑time, no hardware required, used in TLS 1.3 and WireGuard.
  Kyber‑768           2017   NIST post‑quantum standard; secure against Shor's algorithm.
  BLAKE3              2020   Extremely fast, parallelizable, can be used as a keyed hash or PRF.
  Argon2              2015   Memory‑hard function, resistant to ASIC/GPU cracking.
  X25519 / Ed25519    2011   Safe elliptic curves, simpler than NIST P‑256, less risk of backdoors.
  Zstandard           2016   LZ77 + FSE entropy coding; much faster than gzip with comparable ratio.
  xxHash3             2019   Non‑cryptographic, but incredibly fast for checksums (up to 60 GB/s).
  ------------------- ------ -------------------------------------------------------------------------

## 11. Complete Examples

### Daily backup script (encryption + compression + removal)

tems-crypt encrypt -i /home/user/docs -o backup-\$(date +%F).tcrypt \\

\--recursive \--compression zstd \--preserve-mode \--key-file backup.key \\

\--remove-original \--progress

### Share a file with a colleague using Kyber (post‑quantum)

\# Colleague sends you their kyber_public.pem

tems-crypt encrypt -i report.pdf -o report.tcrypt \--kyber-hybrid \--recipient-kyber kyber_public.pem

\# You send report.tcrypt to them.

\# They decrypt with their kyber_secret.pem

tems-crypt decrypt -i report.tcrypt -o report.pdf \--kyber-hybrid \--private-kyber kyber_secret.pem

### Generate a checksum file for all logs

tems-crypt hash -i /var/log/ \--recursive \--algorithm blake3 \--output logs.blake3

### Convert a legacy PEM RSA key to raw format

tems-crypt key convert \--input rsa_private.pem \--output rsa_private.raw \--from pem \--to raw

## Final Words

tems‑crypt is designed to be **both usable and future‑proof**. You can protect your data today with classical algorithms, and tomorrow with post‑quantum Kyber --- all in a single tool. Remember to keep your private keys safe, use strong passwords, and always test your backups.

For questions or contributions, visit the repository at [https://github.com/philtems/tems-crypt](https://github.com/philtems/tems-crypt/).

*Happy encrypting!*\
--- Philippe TEMESI, 2026