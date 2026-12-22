//! Generic pure-Rust detached 32-byte digest signing and verification.
//!
//! Supports Ed25519 `.sig` signatures and RSA PKCS#1 v1.5 / SHA-256
//! `.<key-id>.db.sig` signatures backed by X.509 certificates or UEFI `db`
//! EFI Signature Lists, in pure Rust with zero ioctl, mount, or EROFS dependencies.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

#[cfg(feature = "sign")]
pub mod sign;
pub mod verify;

pub use verify::decode_pem_block;
