//! PyTagShield HTTP server binary.
//!
//! Usage:
//!   pytagshield-server /path/to/config.yaml
//!   PYTAGSHIELD_CONFIG=/path/to/config.yaml pytagshield-server
//!
//! The process loads and validates the strict YAML configuration, builds the
//! pipeline and bounded delivery workers, then serves the Axum router until
//! SIGINT/SIGTERM.

mod app;
mod handlers;

use std::env;
use std::error::Error;
use std::io;

use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("pytagshield=info,tower_http=info")),
        )
        .init();

    let args: Vec<String> = env::args().skip(1).collect();
    if let Some(code) = offline_command(&args)? {
        std::process::exit(code);
    }

    let path = match env::args().nth(1) {
        Some(arg) if arg == "--help" || arg == "-h" => {
            println!(
                "Usage: pytagshield-server <config.yaml>\n\
                 \x20      pytagshield-server --lint-sgtm <server-container.json>\n\
                 \x20      pytagshield-server --manifest [--config <config.yaml>] [--sgtm <server-container.json>]\n\
                 \x20      pytagshield-server --check-overlap <client-tags.json> [--config <config.yaml>] [--sgtm <server-container.json>]\n\
                 Environment alternative: PYTAGSHIELD_CONFIG=<config.yaml>"
            );
            return Ok(());
        }
        Some(arg) => arg,
        None => env::var("PYTAGSHIELD_CONFIG").map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "configuration path required: pass <config.yaml> or set PYTAGSHIELD_CONFIG",
            )
        })?,
    };

    let config = pytagshield_core::Config::load(&path)?;
    let listen = config.server.listen.clone();
    let state = app::try_build_state(config)?;
    let router = app::build_router(state);
    let listener = TcpListener::bind(&listen).await?;

    tracing::info!(listen = %listen, config = %path, "pytagshield listening");
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("pytagshield stopped");
    Ok(())
}

/// Server-side destinations from `--config <config.yaml>` (PyTagShield's
/// own) and/or `--sgtm <server-container.json>` (an existing server-side
/// GTM container, audited).
fn audited_destinations(
    args: &[String],
) -> Result<Vec<pytagshield_core::overlap::ServerDestination>, Box<dyn Error>> {
    let mut out = Vec::new();
    let mut seen = false;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--config" => {
                let path = it.next().ok_or("--config needs <config.yaml>")?;
                let config = pytagshield_core::Config::load(path)?;
                out.extend(pytagshield_core::overlap::server_destinations(&config));
                seen = true;
            }
            "--sgtm" => {
                let path = it.next().ok_or("--sgtm needs <server-container.json>")?;
                let export: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(path)?)?;
                out.extend(pytagshield_core::sgtm::server_tags(&export)?);
                seen = true;
            }
            other => return Err(format!("unexpected argument {other}").into()),
        }
    }
    if !seen {
        return Err("give --config <config.yaml> and/or --sgtm <server-container.json>".into());
    }
    Ok(out)
}

/// `--manifest` and `--check-overlap`: print and exit without serving.
/// `--check-overlap` exits 1 when a high-severity finding is reported.
fn offline_command(args: &[String]) -> Result<Option<i32>, Box<dyn Error>> {
    match args.first().map(String::as_str) {
        Some("--lint-sgtm") => {
            let path = args
                .get(1)
                .ok_or("--lint-sgtm needs <server-container.json>")?;
            let export: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
            let findings = pytagshield_core::sgtm_lint::lint(&export)?;
            println!("{}", serde_json::to_string_pretty(&findings)?);
            Ok(Some(i32::from(
                findings.iter().any(|f| f.severity == "high"),
            )))
        }
        Some("--manifest") => {
            let manifest = pytagshield_core::overlap::manifest(audited_destinations(&args[1..])?);
            println!("{}", serde_json::to_string_pretty(&manifest)?);
            Ok(Some(0))
        }
        Some("--check-overlap") => {
            let tags = args
                .get(1)
                .ok_or("--check-overlap needs <client-tags.json>")?;
            let client: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(tags)?)?;
            let server = pytagshield_core::overlap::manifest(audited_destinations(&args[2..])?);
            let findings = pytagshield_core::overlap::check_documents(&server, &client)?;
            println!("{}", serde_json::to_string_pretty(&findings)?);
            Ok(Some(i32::from(
                findings.iter().any(|f| f.severity == "high"),
            )))
        }
        _ => Ok(None),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
