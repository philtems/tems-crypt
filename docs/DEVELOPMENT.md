# Development Guide — TeMS Crypt

## Prerequisites

- Stable Rust (2021 edition; a recent rustc is required by eframe 0.38).
- Linux: X11/Wayland/OpenGL graphical dependencies and GTK3 for `rfd` dialogs.

## Useful Commands

```bash
cargo check
cargo test
cargo build
cargo run                      # launch the graphical interface
cargo run -- --console --help  # CLI help
```

## Code Organization

```text
src/
├── main.rs              # GUI / console dispatch via clap
├── lib.rs               # library and re-exports
├── cli/
│   ├── args.rs          # clap models + cross-validations
│   └── commands.rs      # adapter from commands to the core
├── core/
│   ├── cert.rs          # X.509, CSR, CA, chains, PEM/DER
│   ├── compression.rs   # gzip, zstd, xz
│   ├── crypto.rs        # symmetric encryption, recipients, benchmark
│   ├── error.rs         # structured errors and exit codes
│   ├── hashing.rs       # single/multiple hash, formats, verification
│   ├── header.rs        # .tcrypt v2 format
│   ├── kdf.rs           # Argon2id, PBKDF2
│   ├── key.rs           # key generation/info/fingerprint/conversion
│   ├── keyfile.rs       # TKEY container, Argon2id + AEAD protection
│   ├── pqc.rs           # Kyber-768
│   └── signature.rs     # Ed25519 TSIG0001 signatures
├── gui/
│   ├── mod.rs           # eframe application, navigation, log, tasks
│   ├── state.rs         # form states and constants
│   ├── screens.rs       # egui screens
│   ├── tasks.rs         # operations run in the background
│   └── theme.rs         # light blue theme and shared widgets
└── services/            # shared service layer (to be completed)
```

## Important Conventions

- Errors propagate through `crate::error::Error`; the console and GUI format them.
- Binary formats are versioned and strictly validated:
  - `.tcrypt`: `TCRYPT02`, version 2;
  - keys: `TKEY0001`, version 1;
  - signatures: `TSIG0001`, version 1.
- Ed25519 is never used for encryption.
- Protected keys use Argon2id + AES-256-GCM and must be unlocked when used.
- The GUI runs every long operation in a separate thread and sends a `TaskResult`
  back to the main thread through an `mpsc` channel.
- New GUI fields must be added in `src/gui/state.rs`, rendered in
  `src/gui/screens.rs`, and handled in `src/gui/tasks.rs`.

## Tests

- Unit tests embedded in the core modules (`cargo test`).
- Current coverage:
  - `.tcrypt` v2 header and format rejections;
  - TKEY container, protection, tampering, wrong password;
  - Argon2/PBKDF2 KDF;
  - symmetric encryption/decryption, custom KDF, key file mode;
  - X25519, RSA-OAEP, Kyber recipients, multi-recipient;
  - Ed25519 signatures and `.sig` files;
  - CSR, certificates, CA, issuance, chains, extensions;
  - hash, formats, `verify_hash`, benchmark;
  - strict CLI validations.
- Manual CLI smoke tests to maintain as the project evolves.

## Points of Attention

- CLI/GUI duplication must be gradually absorbed into `src/services/`.
- Fine-grained progress/cancellation is not yet wired into the core.
- `.tcrypt` v1 formats and old raw key files are no longer supported.
- Secrets in memory must be handled carefully; a zeroization review on the GUI
  side is still desirable.
