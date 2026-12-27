//! BLEEP node entry point.
//!
//! The node itself lives in the `bleep_node` library ([`bleep_node::node`]); this
//! file only owns the process-level concerns: logging, the startup banner, one
//! await on [`bleep_node::run`], and the exit status.
//!
//! Keeping it this thin is deliberate. Every failure path inside the node returns
//! `Err`, which is logged here with the operator-facing reason and turned into a
//! non-zero exit status. Nothing calls `std::process::exit`, so destructors run and
//! buffered logs are flushed even on a failed startup.
#![recursion_limit = "256"]

use log::error;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    bleep_node::init_node_logging();
    bleep_node::log_startup_banner();

    match bleep_node::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            error!("❌ Node startup failed: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
