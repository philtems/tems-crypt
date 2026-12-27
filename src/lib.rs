pub mod cli;
pub mod core;
pub mod gui;
pub mod services;

// Compatibility re-exports while the core modules are progressively migrated
// into the dedicated `core` namespace.
pub use core::{cert, compression, crypto, error, hashing, header, kdf, key, keyfile, pqc, signature};
