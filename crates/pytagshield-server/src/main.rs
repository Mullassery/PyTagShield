//! PyTagShield HTTP server binary.
//!
//! Usage:
//!   pytagshield-server /path/to/config.yaml
//!   PYTAGSHIELD_CONFIG=/path/to/config.yaml pytagshield-server
//!   pytagshield-server --check config.yaml [--format text|json|sarif] [--fail-on high]
//!
//! `--check` lints the configuration's policy without starting the server
//! and exits 1 when any finding reaches the threshold (CI gate), 2 when the
//! configuration does not load at all.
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

    if env::args().nth(1).as_deref() == Some("--check") {
        std::process::exit(check(env::args().skip(2).collect()));
    }

    let path = match env::args().nth(1) {
        Some(arg) if arg == "--help" || arg == "-h" => {
            println!(
                "Usage: pytagshield-server <config.yaml>\n\
                 \x20      pytagshield-server --check <config.yaml> [--format text|json|sarif] [--fail-on none|low|medium|high|critical]\n\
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

/// `--check`: lint the policy, print findings, return the exit code.
fn check(args: Vec<String>) -> i32 {
    use pytagshield_core::policy::{FailOn, Severity};

    let mut path: Option<String> = None;
    let mut format = "text".to_owned();
    let mut fail_on: Option<String> = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--format" => format = it.next().unwrap_or_default(),
            "--fail-on" => fail_on = it.next(),
            other if path.is_none() => path = Some(other.to_owned()),
            other => {
                eprintln!("unexpected argument: {other}");
                return 2;
            }
        }
    }
    let Some(path) = path.or_else(|| env::var("PYTAGSHIELD_CONFIG").ok()) else {
        eprintln!("--check needs a configuration path");
        return 2;
    };
    let config = match pytagshield_core::Config::load_ungated(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let threshold: Option<Severity> = match fail_on.as_deref() {
        Some(v) => {
            match serde_json::from_value::<FailOn>(serde_json::Value::String(v.to_owned())) {
                Ok(f) => f.severity(),
                Err(_) => {
                    eprintln!("--fail-on: expected none, low, medium, high or critical");
                    return 2;
                }
            }
        }
        None => config.policy.gate_threshold().or(Some(Severity::High)),
    };
    let findings = config.lint();
    match format.as_str() {
        "json" => println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "config": path,
                "config_fingerprint": config.fingerprint,
                "policy_version": config.policy.version,
                "environment": config.policy.environment,
                "fail_on": threshold.map(|s| s.as_str()),
                "findings": findings,
            }))
            .unwrap_or_default()
        ),
        "sarif" => println!(
            "{}",
            serde_json::to_string_pretty(&pytagshield_core::lint::to_sarif(&findings, &path))
                .unwrap_or_default()
        ),
        "text" => {
            if findings.is_empty() {
                println!("{path}: no policy findings");
            }
            for f in &findings {
                println!(
                    "{:<8} {:<40} {}\n         {}\n         fix: {}",
                    f.severity.as_str(),
                    f.rule,
                    f.location,
                    f.message,
                    f.remediation
                );
            }
        }
        other => {
            eprintln!("--format: unknown '{other}' (text, json, sarif)");
            return 2;
        }
    }
    match threshold {
        Some(t) if findings.iter().any(|f| f.severity >= t) => 1,
        _ => 0,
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
