//! BLEEP node library.
//!
//! The node used to be a single ~5 000-line binary (`src/bin/main.rs`), so none of
//! its logic could be exercised by a test harness: a `#[cfg(test)]` module inside a
//! binary target cannot reach the wiring, and nothing could be reused by
//! `bleep-loadgen` or the integration tests.
//!
//! The wiring now lives in [`node`], which is an ordinary library module:
//!
//! - `cargo test -p bleep-root --lib` runs the node's unit tests,
//! - `src/bin/main.rs` is a thin entry point that installs logging and calls
//!   [`node::run`],
//! - startup failures travel back to the entry point as `Err`, so the operator sees
//!   a logged reason and a non-zero exit status instead of a bare `process::exit`.
#![recursion_limit = "256"]

pub mod node;

pub use node::{init_node_logging, log_startup_banner, run};
