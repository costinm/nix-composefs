//! Pooled async `9P2000.L` core wire codec, buffer pool, server loop, and pipelined client.
//!
//! Designed as a lightweight, dependency-minimal foundation reusable by both
//! `composefs-sync` and downstream servers (such as `ssh-mesh/crates/mesh9p`).

#![forbid(unsafe_code)]

pub mod client;
pub mod pool;
pub mod proto;
pub mod server;

pub use client::{Client9p, connect_tcp, connect_tcp_with_msize, connect_unix, connect_unix_with_msize};
pub use pool::{BufPool, DEFAULT_MAX_LARGE, PooledBuf};
pub use server::{Attr9p, Handler9p, serve_stdio, serve_stream, serve_tcp, serve_tcp_listener, serve_unix, serve_unix_listener};
