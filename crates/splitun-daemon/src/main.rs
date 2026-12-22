use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, anyhow, bail};
use splitun_daemon::api::AuthContext;
use splitun_daemon::cgroup::CgroupManager;
use splitun_daemon::daemon;
use splitun_daemon::logs::{self, LogHubLayer};
use splitun_daemon::net;
use splitun_daemon::placement::AppPlacement;
use splitun_daemon::policy::Policy;
use splitun_daemon::resolver;
use splitun_daemon::socket_activation;
use splitun_daemon::store::{DEFAULT_STATE_DIR, Store};
use splitun_daemon::vpn::OpenConnectEngine;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

struct Args {
    socket: Option<PathBuf>,
    remove_stale_socket: bool,
    state_dir: PathBuf,
    stay_alive: bool,
}

fn main() -> anyhow::Result<()> {
    let args = parse_args()?;
    init_tracing();

    // Network and resolver state is process-wide, so only one daemon may run
    // even when different control socket paths are used.
    let _global_lock = socket_activation::acquire_global_lock()
        .context("failed to acquire global daemon state lock")?;
    if let Err(error) = logs::init_persistence(&args.state_dir.join("daemon.jsonl"), 2000) {
        tracing::warn!("failed to initialize persistent logs: {error}");
    }

    // Acquire and validate the socket before starting worker threads: the
    // inherited socket is taken from fd 3 and LISTEN_* is cleared here.
    let (listener, activated, _lock, path) =
        socket_activation::acquire_listener(args.socket, args.remove_stale_socket)
            .context("failed to acquire control socket")?;
    tracing::info!(
        socket = %path.display(),
        activated,
        "splitun-daemon starting"
    );

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build tokio runtime")?;
    let result = runtime.block_on(async_main(
        listener,
        activated,
        args.state_dir,
        args.stay_alive,
    ));
    if !activated
        && let Err(error) = std::fs::remove_file(&path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(
            socket = %path.display(),
            "failed to remove control socket: {error}"
        );
    }
    result
}

async fn async_main(
    listener: StdUnixListener,
    activated: bool,
    state_dir: PathBuf,
    stay_alive: bool,
) -> anyhow::Result<()> {
    listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(listener)?;

    resolver::restore_system_resolv_conf()
        .map_err(|error| anyhow!(error))
        .context("failed to restore residual resolver configuration")?;
    net::cleanup_residual()
        .await
        .map_err(|error| anyhow!(error))
        .context("failed to clean up residual tunnel state")?;

    let store = Store::open(&state_dir)
        .map_err(|error| anyhow!(error))
        .context("failed to load daemon state")?;
    let policy = Policy::new(&store.rules()).map_err(anyhow::Error::msg)?;
    let keep = AppPlacement::cgroup_names(&policy);
    AppPlacement::cleanup_residual(&keep)
        .map_err(|error| anyhow!(error))
        .context("failed to clean up residual app cgroups")?;
    let placement = AppPlacement::new(CgroupManager::system());
    let auth = AuthContext::for_listener(&listener);
    let engine = Arc::new(OpenConnectEngine::new(tokio::runtime::Handle::current()));
    daemon::run(
        listener, engine, auth, activated, store, stay_alive, placement,
    )
    .await
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .with(LogHubLayer::new())
        .init();
}

fn parse_args() -> anyhow::Result<Args> {
    let mut args = Args {
        socket: None,
        remove_stale_socket: false,
        state_dir: PathBuf::from(DEFAULT_STATE_DIR),
        stay_alive: false,
    };
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--socket" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| anyhow!("--socket requires a path"))?;
                args.socket = Some(PathBuf::from(value));
            }
            "--remove-stale-socket" => {
                args.remove_stale_socket = true;
            }
            "--state-dir" => {
                let value = arguments
                    .next()
                    .ok_or_else(|| anyhow!("--state-dir requires a path"))?;
                args.state_dir = PathBuf::from(value);
            }
            "--stay-alive" => {
                args.stay_alive = true;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: splitun-daemon [--socket PATH] [--remove-stale-socket] [--state-dir PATH] [--stay-alive]\n\n\
                     Without LISTEN_FDS, binds PATH (default /run/splitun/control.sock).\n\
                     An existing socket file is never removed unless --remove-stale-socket is given.\n\
                     Profiles, rules and the encrypted vault live in PATH (default /var/lib/splitun).\n\
                     --stay-alive keeps a manually started daemon running while idle (for use with splitun-web without systemd socket activation)."
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument: {other}"),
        }
    }
    Ok(args)
}
