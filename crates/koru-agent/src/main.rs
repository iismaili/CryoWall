#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

//! `koru-agent` — Unprivileged user-session relay (`systemd --user`, `ADR-003`).
//!
//! Receives only redacted incident summaries over the local Unix domain socket
//! and forwards desktop notifications in Faz 10. Holds zero privileged capabilities.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use koru_core::{LogFormat, init_structured_logging};
use koru_events::{IPC_SCHEMA_VERSION, MAX_IPC_FRAME_BYTES};

#[derive(Debug, Parser)]
#[command(
    name = "koru-agent",
    version,
    about = "KORU unprivileged user-session notification and IPC relay agent"
)]
struct Cli {
    /// Local Unix domain socket path exposed by `korud`.
    #[arg(long, default_value = "/run/koru/korud.sock")]
    socket: PathBuf,

    /// Print agent capabilities/protocol version and exit.
    #[arg(long)]
    status: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_structured_logging(LogFormat::Json);

    if cli.status {
        println!(
            "koru-agent skeleton ready (ipc_schema_version={IPC_SCHEMA_VERSION}, max_frame_bytes={MAX_IPC_FRAME_BYTES}, socket={})",
            cli.socket.display()
        );
        return ExitCode::SUCCESS;
    }

    tracing::info!(
        ipc_schema_version = IPC_SCHEMA_VERSION,
        max_frame_bytes = MAX_IPC_FRAME_BYTES,
        "koru_agent_skeleton_initialized"
    );
    ExitCode::SUCCESS
}
