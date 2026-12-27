# Roadmap — TeMS Crypt

This roadmap traces completed changes, key structural decisions and remaining work.

## Key Decisions

- Deliberate format break: old `.tcrypt` v1 (`TCRYPT01`) files are explicitly rejected; the current format is `.tcrypt` v2 (`TCRYPT02`).
- Asymmetric encryption:
  - X25519 for ephemeral key exchange;
  - RSA-OAEP-SHA256 for RSA;
  - Kyber-768 in hybrid post-quantum KEM mode;
  - Ed25519 reserved for signatures, never for encryption.
- Progress: planned per file and per phase; the core does not yet have detailed callbacks, so the GUI currently shows an activity indicator and a log.
- Strict and explicit errors, with no silently ignored options.
- CLI based on `clap`.
- egui/eframe graphical interface by default; pure console mode with `--console`.

---

## Completed Work

### Batch 1 — CLI Foundations and Architecture

- Added `clap` with typed parsing.
- Split into `src/core/`, `src/cli/`, `src/gui/`, `src/services/` (the last one still largely to be populated).
- Created `src/lib.rs` and shared library.
- Graphical mode by default, `--console` for console mode.
- Structured errors with exit codes and `Hint:` messages.
- Strict validation of incompatible options and invalid values.

### Batch 2 — `.tcrypt` v2 Format

- Magic `TCRYPT02`, version 2.
- Explicit binary header with controlled lengths and robust validation.
- Explicit rejection of v1 files: `LegacyFormat`.
- Complete storage:
  - actual creation date;
  - encryption mode and authentication type;
  - symmetric algorithm;
  - KDF and parameters;
  - salt, IV;
  - compression (algorithm, level, sizes) for all modes;
  - integrity hash;
  - original name, size, permissions and timestamp;
  - recipients and key envelopes.
- Fix discovered during tests: order of values returned by `pqcrypto-kyber::encapsulate`.

### Batch 3 — `TKEY` Key Container

- Unified container `TKEY0001`, version 1.
- Types: `aes-128`, `aes-256`, `chacha20`, `x25519`, `ed25519`, `rsa-2048/3072/4096`, `ecdsa-p256/p384`, `kyber-768`.
- Roles: `symmetric`, `private`, `public`.
- Encodings: `raw`, `hex`, `base64`, `pem`.
- Password protection: Argon2id + AES-256-GCM, salt, nonce and AAD.
- BLAKE3 checksum of the container.
- New commands/options: `--key-password`, `--ask-key-password`, `--key-password-file`, `--key-password-env`.
- Updated `key generate/info/fingerprint/convert` and key usage by `encrypt/decrypt/verify`.
- X25519 fix: use of `StaticSecret`.

### Batch 4 — Symmetric Modes and KDF

- Module `src/core/kdf.rs`.
- Configurable Argon2id (`m`, `t`, `p`) and PBKDF2-HMAC-SHA256 (`iterations`).
- Parameters stored in the v2 header and read back during decryption and verification.
- Clear separation:
  - password mode: KDF + salt;
  - key file mode: 32-byte key used directly, without KDF or salt.
- Strict validation of KDF parameters and combinations with `--key-file`.

### Batch 5 — Encryption for Recipients

- Unified model using a random 32-byte content key `CEK`.
- CEK envelope:
  - X25519: ephemeral key, DH, BLAKE3 derivation, AES-256-GCM envelope;
  - RSA-2048/4096: RSA-OAEP-SHA256;
  - Kyber-768: KEM encapsulation, BLAKE3 derivation, AES-256-GCM envelope.
- Multi-recipient support with repeatable `--recipient`.
- Optional `--asymmetric` as verification of the expected type.
- Unified decryption with `--private-key`, legacy Kyber options retained.
- Ed25519 explicitly rejected as a recipient.
- Complete recipient records stored in the v2 header.
- Compression, integrity and metadata restoration in recipient mode.

### Batch 6 — Ed25519 Signatures

- Module `src/core/signature.rs`.
- Detached `TSIG0001` format of 171 bytes:
  - BLAKE3 digest;
  - Ed25519 public key;
  - BLAKE3 fingerprint;
  - Ed25519 signature.
- Digest computed in streaming mode with domain separation:
  `tems-crypt ed25519 detached signature v1`.
- Commands:
  - `sign -i <file> --private-key <key> [-o <sig>]`;
  - `verify-signature -i <file> --signature <sig> --public-key <key>`.
- Distinct errors: invalid format, wrong key, modified file, invalid signature.

### Batch 7 — SSL/TLS Certificates and CSRs

- Module `src/core/cert.rs` based on `rcgen` + `x509-parser`.
- Added key types: `rsa-3072`, `ecdsa-p256`, `ecdsa-p384` (RSA/ECDSA/Ed25519 usable for X.509).
- `cert` commands:
  - `cert csr generate / inspect / verify`;
  - `cert self-signed`;
  - `cert ca create`;
  - `cert issue`;
  - `cert inspect`;
  - `cert verify-chain`;
  - `cert bundle`;
  - `cert convert`.
- Options: full subject, DNS/IP/URI/email SANs, KeyUsage, ExtendedKeyUsage, CA/pathlen, CRL, AIA/OCSP, policies, custom OID/DER extensions, validity by days or dates, explicit serial, signature hash, PEM/DER formats.
- Documented limitation: CRL/AIA/policies/custom extensions are not requested in a CSR; they apply to certificate issuance/creation.

### Batch 8 — Hash, Verification and Benchmark

- Structured `HashResult`, `HashOutput` results.
- Fix for `raw` format: exact binary bytes, without lossy UTF-8 conversion.
- Complete single and multi JSON output, without truncation.
- Strict rejections:
  - multi-algorithm `raw`, directory, `--check`;
  - `--check` outside hex/base64;
  - zero iterations.
- Extended `verify`:
  - password, file/env, key file, asymmetric private key;
  - legacy Kyber options;
  - explicit error if no hash is stored.
- Structured `BenchmarkResult` benchmark with duration, size and throughput, usable by the GUI.
- Added SHA3-256 and SHA3-512 to the benchmark.

### Batch 9 — egui Graphical Interface

- egui/eframe 0.38, graphical mode by default, `--console` retained.
- Light blue theme: cobalt blue, navy blue, steel blue, sky blue.
- Modules under `src/gui/`:
  - `mod.rs`: application, navigation, log, asynchronous tasks;
  - `theme.rs`: palette and widgets;
  - `state.rs`: form state;
  - `screens.rs`: screens;
  - `tasks.rs`: operation execution.
- Covered screens:
  - encrypt / decrypt / hash;
  - keys (generate, info, fingerprint, convert);
  - inspect `.tcrypt` / verify integrity;
  - sign / verify signature;
  - certificates (all sub-flows);
  - benchmark;
  - About.
- File pickers via `rfd`.
- Background thread execution, activity indicator, blue-colored log.
- CLI fix: `--integrity sha3` mapped to `sha3-256`, extended variants.

---

## Remaining Work / Recommended Improvements

### Documentation

- Completely rewrite `README.md` or replace it with an up-to-date user manual (currently inherited from v1.0.0).
- Maintain `docs/USAGE.md`, `docs/DEVELOPMENT.md` and `docs/ROADMAP.md`.
- Add examples of complete scenarios (web CA, signature, multi-recipient encrypted backup).

### Architecture

- Populate `src/services/` with use cases shared by the CLI/GUI.
- Remove duplication between `src/cli/commands.rs` and `src/gui/tasks.rs` (directory walking, authentication resolution, etc.).
- Introduce a per-file/per-phase progress and cancellation API.
- Add log/event callbacks to avoid remaining `println!` calls in some core paths.

### GUI

- Cancel button and per-file/per-phase progress bar.
- Persistence of non-sensitive fields and recent paths.
- File drag-and-drop.
- Result copying, log export.
- Possible internationalization.
- Interface tests (headless smoke tests if possible).
- Systematic verification on Windows/macOS/Linux.

### Security

- Review secret memory management (GUI, password `String`s, zeroization).
- Evaluate limiting/clearing passwords from GUI states.
- Clearly document cryptographic limits and format choices.

### Certificates

- CRL generation.
- Possible PKCS#12 (`.p12`) export.
- Import/issuance with a CSR containing custom extensions.
- More complete chain validation (pathlen, name constraints, usages).

### Quality

- End-to-end CLI and GUI task integration tests.
- Regression tests on corrupted/truncated v2 files and TKEY containers.
- GitHub Actions CI (format, clippy, tests, build).
- Fuzzing of header parsers, key container, CSR/certificates and signatures.
- Dependency and binary size audit.
