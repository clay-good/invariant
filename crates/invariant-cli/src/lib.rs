//! Unified Invariant CLI library.
//!
//! Top-level dispatch: `invariant <domain> <subcommand>`.

#![forbid(unsafe_code)]

pub mod biosynthesis;
pub mod key_file;
pub mod key_source;
pub mod robotics;
pub mod tpm_policy;
