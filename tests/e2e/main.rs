//! End-to-end tests: the real `rot8` binary (built by `cargo test`) run as a child process in a sandbox.
//! One test binary on purpose: it links the crate's dependencies once.
//!   cli    flags, help, version and error exits
//!   scan   a repository scan and the three report files it writes
//!   tls    database endpoints served by loopback TLS servers (hybrid post-quantum, classical, TLS 1.2, no TLS)
//!   serve  `rot8 serve` as a child: uploads, connect/disconnect and the dashboard pages
#[path = "../common/mod.rs"]
mod common;

mod cli;
mod scan;
mod serve;
mod tls;
