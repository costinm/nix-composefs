//! Pure-Rust detached 32-byte digest signing and verification.
//!
//! Supports Ed25519 and RSA PKCS#1 v1.5 / SHA-256 X.509 detached
//! `.<16-hex-key-id>.sig` signatures in pure Rust with zero ioctl, mount,
//! EFI, or EROFS dependencies.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

#[cfg(feature = "sign")]
pub mod sign;
pub mod verify;

pub use verify::decode_pem_block;
