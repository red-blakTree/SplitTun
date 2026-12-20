//! systemd socket activation, manual socket binding and instance locking.

use std::env;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

pub const DEFAULT_SOCKET_PATH: &str = "/run/splitun/control.sock";
pub const GLOBAL_LOCK_PATH: &str = "/run/splitun/state.lock";

/// Keeps the flock held for as long as the daemon runs.
pub struct InstanceLock {
    _file: File,
}

fn parse_listen_env(
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    current_pid: u32,
) -> Result<Option<usize>, String> {
    match (listen_pid, listen_fds) {
        (None, None) => Ok(None),
        (Some(pid), Some(fds)) => {
            let pid: u32 = pid
                .parse()
                .map_err(|_| format!("invalid LISTEN_PID: {pid}"))?;
            if pid != current_pid {
                return Ok(None);
            }
            let count: usize = fds
                .parse()
                .map_err(|_| format!("invalid LISTEN_FDS: {fds}"))?;
            if count == 0 {
                return Ok(None);
            }
            if count != 1 {
                return Err(format!(
                    "expected exactly one socket in LISTEN_FDS, got {count}"
                ));
            }
            Ok(Some(count))
        }
        (Some(_), None) | (None, Some(_)) => {
            Err("LISTEN_PID and LISTEN_FDS must be set together".into())
        }
    }
}

/// Take the inherited listener from systemd. Returns `None` when the daemon
/// was not started by socket activation.
fn inherited_listener() -> Result<Option<StdUnixListener>> {
    let pid = env::var("LISTEN_PID").ok();
    let fds = env::var("LISTEN_FDS").ok();
    // SAFETY: startup is single-threaded here; no other thread reads the
    // environment, and clearing these variables stops future children from
    // inheriting a stale socket-activation environment.
    unsafe {
        env::remove_var("LISTEN_PID");
        env::remove_var("LISTEN_FDS");
        env::remove_var("LISTEN_FDNAMES");
    }
    let count = parse_listen_env(pid.as_deref(), fds.as_deref(), std::process::id())
        .map_err(|message| anyhow!(message))?;
    let Some(_) = count else {
        return Ok(None);
    };

    // SAFETY: systemd passed file descriptor 3 as a listening Unix socket.
    let listener = unsafe { StdUnixListener::from_raw_fd(3) };
    validate_listening_stream(listener.as_raw_fd())?;
    Ok(Some(listener))
}

fn validate_listening_stream(fd: i32) -> Result<()> {
    let domain = getsockopt_int(fd, libc::SO_DOMAIN)?;
    if domain != libc::AF_UNIX {
        bail!("inherited file descriptor is not a Unix socket");
    }
    let socket_type = getsockopt_int(fd, libc::SO_TYPE)?;
    if socket_type != libc::SOCK_STREAM {
        bail!("inherited file descriptor is not a stream socket");
    }
    let accepting = getsockopt_int(fd, libc::SO_ACCEPTCONN)?;
    if accepting == 0 {
        bail!("inherited socket is not listening");
    }
    Ok(())
}

fn getsockopt_int(fd: i32, option: i32) -> Result<i32> {
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the pointer and length refer to live, correctly sized storage.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(value)
}

fn bind_manual(path: &Path, remove_stale: bool) -> Result<StdUnixListener> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                bail!("refusing to remove non-socket file {}", path.display());
            }
            if !remove_stale {
                bail!(
                    "socket {} already exists; remove the stale socket or pass --remove-stale-socket",
                    path.display()
                );
            }
            fs::remove_file(path)
                .with_context(|| format!("failed to remove stale {}", path.display()))?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    }

    let listener = StdUnixListener::bind(path)
        .with_context(|| format!("failed to bind {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
        .with_context(|| format!("failed to set permissions on {}", path.display()))?;
    set_socket_group(path)?;
    Ok(listener)
}

/// Give the manual socket to the `splitun` group when that group exists, so
/// manual mode matches the systemd unit's socket ownership.
fn set_socket_group(path: &Path) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let Some(gid) = splitun_gid() else {
        return Ok(());
    };
    let path =
        CString::new(path.as_os_str().as_bytes()).context("socket path contains a NUL byte")?;
    // SAFETY: `path` is a valid NUL-terminated string and chown does not take
    // ownership of it. A uid of -1 leaves the owner unchanged.
    let result = unsafe { libc::chown(path.as_ptr(), !0 as libc::uid_t, gid) };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to set socket group to {gid}"));
    }
    Ok(())
}

fn splitun_gid() -> Option<libc::gid_t> {
    let name = CString::new("splitun").expect("group name has no NUL");
    // SAFETY: called before any threads are started, so the static result from
    // getgrnam cannot be overwritten concurrently.
    let group = unsafe { libc::getgrnam(name.as_ptr()) };
    if group.is_null() {
        None
    } else {
        Some(unsafe { (*group).gr_gid })
    }
}

fn acquire_lock(path: &Path) -> Result<InstanceLock> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("failed to open lock file {}", path.display()))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to restrict permissions on {}", path.display()))?;
    // SAFETY: flock operates on the live file descriptor owned by `file`.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        bail!("another splitun-daemon instance holds {}", path.display());
    }
    Ok(InstanceLock { _file: file })
}

fn lock_path_for(socket_path: &Path) -> PathBuf {
    let mut lock_path = socket_path.as_os_str().to_os_string();
    lock_path.push(".lock");
    PathBuf::from(lock_path)
}

/// Lock protecting the process-wide network and resolver state (`nftables`,
/// policy rules, routes, TUN and `/etc/resolv.conf`). Unlike the socket lock,
/// this is independent of the `--socket` path.
pub fn acquire_global_lock() -> Result<InstanceLock> {
    acquire_lock(Path::new(GLOBAL_LOCK_PATH))
}

/// Acquire the control listener from systemd or bind it manually. The
/// returned lock must stay alive for the whole daemon lifetime.
pub fn acquire_listener(
    socket_arg: Option<PathBuf>,
    remove_stale_socket: bool,
) -> Result<(StdUnixListener, bool, InstanceLock, PathBuf)> {
    if let Some(listener) = inherited_listener()? {
        let path = listener
            .local_addr()
            .ok()
            .and_then(|addr| addr.as_pathname().map(Path::to_owned))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
        let lock = acquire_lock(&lock_path_for(&path))?;
        listener.set_nonblocking(true)?;
        return Ok((listener, true, lock, path));
    }

    let path = socket_arg.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    let lock = acquire_lock(&lock_path_for(&path))?;
    let listener = bind_manual(&path, remove_stale_socket)?;
    listener.set_nonblocking(true)?;
    Ok((listener, false, lock, path))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_socket_path(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "splitun-sa-test-{}-{name}-{}.sock",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn absent_environment_means_manual_mode() {
        assert_eq!(parse_listen_env(None, None, 42), Ok(None));
    }

    #[test]
    fn environment_for_another_process_is_ignored() {
        assert_eq!(parse_listen_env(Some("7"), Some("1"), 42), Ok(None));
    }

    #[test]
    fn one_inherited_socket_is_accepted() {
        assert_eq!(parse_listen_env(Some("42"), Some("1"), 42), Ok(Some(1)));
    }

    #[test]
    fn multiple_inherited_sockets_are_rejected() {
        assert!(parse_listen_env(Some("42"), Some("2"), 42).is_err());
    }

    #[test]
    fn incomplete_environment_is_rejected() {
        assert!(parse_listen_env(Some("42"), None, 42).is_err());
        assert!(parse_listen_env(None, Some("1"), 42).is_err());
    }

    #[test]
    fn non_unix_listener_is_rejected() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(validate_listening_stream(listener.as_raw_fd()).is_err());
    }

    #[test]
    fn unix_listener_is_accepted() {
        let path = temp_socket_path("validate");
        let listener = StdUnixListener::bind(&path).unwrap();
        assert!(validate_listening_stream(listener.as_raw_fd()).is_ok());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn manual_bind_refuses_existing_socket_without_opt_in() {
        let path = temp_socket_path("stale");
        let _existing = StdUnixListener::bind(&path).unwrap();
        assert!(bind_manual(&path, false).is_err());
        let _listener = bind_manual(&path, true).unwrap();
        let _ = fs::remove_file(&path);
    }
    #[test]
    fn lock_file_is_private() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_socket_path("lock").with_extension("lock");
        let _lock = acquire_lock(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_file(&path);
    }
}
