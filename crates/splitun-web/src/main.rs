mod auth;
mod client;
mod events;
mod server;
mod vault;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, anyhow, bail};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use client::{DEFAULT_SOCKET_PATH, DaemonClient};
use events::EventHub;
use server::AppState;
use vault::VaultCache;

struct Args {
    listen: SocketAddr,
    socket: PathBuf,
    token: Option<String>,
}

fn main() -> anyhow::Result<()> {
    init_tracing();
    let args = parse_args()?;
    if args.listen.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        bail!(
            "refusing to listen on {}: splitun-web only binds 127.0.0.1",
            args.listen
        );
    }
    let token = match args.token {
        Some(token) if !auth::startup_token_is_strong(&token) && !token.is_empty() => bail!(
            "--token is too weak: use at least {} characters from at least {} distinct symbols",
            auth::MIN_STARTUP_TOKEN_LEN,
            auth::MIN_STARTUP_TOKEN_SYMBOLS
        ),
        Some(token) if !token.is_empty() => token,
        Some(_) => bail!("--token must not be empty"),
        None => auth::generate_token(),
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build tokio runtime")?;
    runtime.block_on(async_main(args.listen, args.socket, token))
}

async fn async_main(listen: SocketAddr, socket: PathBuf, token: String) -> anyhow::Result<()> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("failed to bind Web UI on {listen}"))?;
    let port = listener
        .local_addr()
        .context("failed to read Web UI listener address")?
        .port();
    let state = AppState {
        daemon: DaemonClient::new(socket.clone()),
        port,
        startup_token: Arc::new(token.clone()),
        vault: Arc::new(Mutex::new(VaultCache::new())),
        sessions: Arc::new(Mutex::new(auth::SessionStore::new())),
        login_limiter: Arc::new(Mutex::new(auth::LoginLimiter::new())),
        edit_lock: Arc::new(tokio::sync::Mutex::new(())),
        events: EventHub::new(),
    };
    eprintln!(
        "SplitTun Web UI: http://127.0.0.1:{port}/?token={token}\n\
         (daemon control socket: {})",
        socket.display()
    );
    axum::serve(listener, server::build_router(state))
        .await
        .map_err(|error| anyhow!("Web server failed: {error}"))
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn parse_args() -> anyhow::Result<Args> {
    let mut args = Args {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787),
        socket: PathBuf::from(DEFAULT_SOCKET_PATH),
        token: std::env::var("SPLITUN_WEB_TOKEN").ok(),
    };
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--listen" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| anyhow!("--listen requires an address"))?;
                args.listen = value
                    .parse::<SocketAddr>()
                    .map_err(|error| anyhow!("invalid --listen address {value:?}: {error}"))?;
            }
            "--socket" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| anyhow!("--socket requires a path"))?;
                args.socket = PathBuf::from(value);
            }
            "--token" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| anyhow!("--token requires a value"))?;
                args.token = Some(value);
            }
            "-h" | "--help" => {
                println!(
                    "Usage: splitun-web [--listen 127.0.0.1:PORT] [--socket PATH] [--token TOKEN]\n\n\
                     Serves the local Web UI on loopback. A startup token is generated and\n\
                     printed to stderr unless --token or SPLITUN_WEB_TOKEN is provided."
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument: {other}"),
        }
    }
    Ok(args)
}
