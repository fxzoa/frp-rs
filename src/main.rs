mod client;
mod config;
mod protocol;
mod server;
mod ws;

#[cfg(test)]
mod e2e_tests;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "frp-rs", about = "Lightweight Rust TCP reverse proxy inspired by frp")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run as proxy server (frps equivalent)
    Server {
        #[arg(short, long, default_value = "frps.toml")]
        config: PathBuf,
    },
    /// Run as proxy client (frpc equivalent)
    Client {
        #[arg(short, long, default_value = "frpc.toml")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Server { config } => {
            let cfg = config::ServerConfig::from_file(config)?;
            server::run_server(cfg).await?;
        }
        Commands::Client { config } => {
            let cfg = config::ClientConfig::from_file(config)?;
            client::run_client(cfg).await?;
        }
    }
    Ok(())
}
