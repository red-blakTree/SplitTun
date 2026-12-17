//! Unprivileged launcher that asks the daemon to place the calling process in
//! the cgroup for the app rule matching the target executable before exec.

use std::env;
use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use socket2::{Domain, SockAddr, Socket, Type};

use splitun_protocol::{PROTOCOL_VERSION, Request, Response};

const DEFAULT_SOCKET_PATH: &str = "/run/splitun/control.sock";
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const USAGE: &str = "\
Usage: splitun-launch [--socket PATH] [--] COMMAND [ARGS...]

Ask the running SplitTun daemon to classify COMMAND by its app rules, then
replace this process with COMMAND so the process and its children inherit the
selected cgroup. Without a running daemon or a matching app rule the command
runs directly. With the default control socket, a missing or refused socket means no
VPN session and the command runs directly. An explicitly given --socket must be
available; otherwise the launcher fails without executing COMMAND.";

struct LaunchArgs {
    socket: PathBuf,
    socket_explicit: bool,
    command: OsString,
    args: Vec<OsString>,
}

enum ParsedArgs {
    Help,
    Launch(LaunchArgs),
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("splitun-launch: {error}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), String> {
    let args = match parse_args()? {
        ParsedArgs::Help => {
            println!("{USAGE}");
            return Ok(());
        }
        ParsedArgs::Launch(args) => args,
    };
    let executable = resolve_executable(&args.command)?;
    let proc_exe = proc_exe_path(&executable)?;
    join_app(&args.socket, &proc_exe, !args.socket_explicit)?;

    let mut command = Command::new(&executable);
    command.arg0(&args.command);
    command.args(&args.args);
    let error = command.exec();
    Err(format!(
        "failed to execute {}: {error}",
        executable.display()
    ))
}

fn parse_args() -> Result<ParsedArgs, String> {
    let mut socket = PathBuf::from(DEFAULT_SOCKET_PATH);
    let mut socket_explicit = false;
    let mut rest = Vec::new();
    let mut iter = env::args_os().skip(1);
    let mut parse_options = true;
    while let Some(argument) = iter.next() {
        if parse_options {
            if argument == "--" {
                parse_options = false;
                continue;
            }
            if argument == "-h" || argument == "--help" {
                return Ok(ParsedArgs::Help);
            }
            if argument == "--socket" {
                let value = iter
                    .next()
                    .ok_or_else(|| "--socket requires a path".to_string())?;
                socket = PathBuf::from(value);
                socket_explicit = true;
                continue;
            }
            if argument.to_string_lossy().starts_with('-') {
                return Err(format!("unknown option {}", argument.to_string_lossy()));
            }
            parse_options = false;
        }
        rest.push(argument);
    }
    let mut rest = rest.into_iter();
    let command = rest.next().ok_or_else(|| USAGE.to_string())?;
    Ok(ParsedArgs::Launch(LaunchArgs {
        socket,
        socket_explicit,
        command,
        args: rest.collect(),
    }))
}

/// Resolve the command to a canonical absolute executable path (symlinks
/// followed). Scripts are mapped to their shebang interpreter later by
/// `proc_exe_path`.
fn resolve_executable(command: &OsStr) -> Result<PathBuf, String> {
    if command.as_bytes().contains(&b'/') {
        let path = PathBuf::from(command);
        if !is_executable_file(&path) {
            return Err(format!("not an executable file: {}", path.display()));
        }
        return fs::canonicalize(&path)
            .map_err(|error| format!("cannot resolve executable {}: {error}", path.display()));
    }

    let search_path = env::var_os("PATH").unwrap_or_else(|| {
        OsString::from("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    });
    for directory in env::split_paths(&search_path) {
        let directory = if directory.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            directory
        };
        let candidate = directory.join(command);
        if is_executable_file(&candidate) {
            return fs::canonicalize(&candidate).map_err(|error| {
                format!("cannot resolve executable {}: {error}", candidate.display())
            });
        }
    }
    Err(format!(
        "command not found in PATH: {}",
        command.to_string_lossy()
    ))
}

/// Path `/proc/<pid>/exe` reports after exec: scripts run through their
/// shebang interpreter. Linux limits the shebang line to its 256-byte buffer.
fn proc_exe_path(executable: &Path) -> Result<PathBuf, String> {
    let mut file = match fs::File::open(executable) {
        Ok(file) => file,
        Err(_) => return Ok(executable.to_path_buf()),
    };
    let mut head = [0u8; 256];
    let read = match file.read(&mut head) {
        Ok(read) => read,
        Err(_) => return Ok(executable.to_path_buf()),
    };
    if read >= 2 && &head[..2] == b"#!" {
        let rest = &head[2..read];
        let line_end = rest
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap_or(rest.len());
        let line = String::from_utf8_lossy(&rest[..line_end]);
        if let Some(interpreter) = line.split_whitespace().next()
            && Path::new(interpreter).is_absolute()
        {
            let interpreter = Path::new(interpreter);
            return fs::canonicalize(interpreter).map_err(|error| {
                format!(
                    "cannot resolve script interpreter {}: {error}",
                    interpreter.display()
                )
            });
        }
    }
    Ok(executable.to_path_buf())
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    let Ok(path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `path` is a valid NUL-terminated path; access only reads it.
    unsafe { libc::access(path.as_ptr(), libc::X_OK) == 0 }
}

fn connect_control_socket(path: &Path, timeout: Duration) -> std::io::Result<UnixStream> {
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    let address = SockAddr::unix(path)?;
    match socket.connect(&address) {
        Ok(()) => {}
        Err(error)
            if error.kind() == std::io::ErrorKind::WouldBlock
                || error.raw_os_error() == Some(libc::EINPROGRESS) =>
        {
            wait_writable(socket.as_raw_fd(), timeout)?;
        }
        Err(error) => return Err(error),
    }
    if let Some(error) = socket.take_error()? {
        return Err(error);
    }
    socket.set_nonblocking(false)?;
    Ok(socket.into())
}

fn wait_writable(fd: RawFd, timeout: Duration) -> std::io::Result<()> {
    let mut poll_fd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    loop {
        // SAFETY: poll only reads/writes the single live pollfd during the call.
        let result = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
        if result > 0 {
            return Ok(());
        }
        if result == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!(
                    "connecting to control socket timed out after {}s",
                    timeout.as_secs_f64()
                ),
            ));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn join_app(
    socket: &Path,
    executable: &Path,
    allow_direct_without_daemon: bool,
) -> Result<(), String> {
    let exe_path = executable
        .to_str()
        .ok_or_else(|| "executable path is not valid UTF-8".to_string())?;
    let stream = match connect_control_socket(socket, CONTROL_TIMEOUT) {
        Ok(stream) => stream,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                || error.kind() == std::io::ErrorKind::ConnectionRefused =>
        {
            if allow_direct_without_daemon {
                // The default socket has no daemon, so there is no VPN session.
                return Ok(());
            }
            return Err(format!(
                "control socket {} is not available ({error}); refusing to run the target directly",
                socket.display()
            ));
        }
        Err(error) => {
            return Err(format!(
                "failed to connect to control socket {}: {error}",
                socket.display()
            ));
        }
    };
    stream
        .set_read_timeout(Some(CONTROL_TIMEOUT))
        .map_err(|error| format!("failed to set control socket timeout: {error}"))?;
    stream
        .set_write_timeout(Some(CONTROL_TIMEOUT))
        .map_err(|error| format!("failed to set control socket timeout: {error}"))?;

    let request = Request::JoinApp {
        protocol_version: PROTOCOL_VERSION,
        exe_path: exe_path.to_owned(),
    };
    let mut bytes = serde_json::to_vec(&request)
        .map_err(|error| format!("failed to encode launcher request: {error}"))?;
    bytes.push(b'\n');
    let mut writer = &stream;
    writer
        .write_all(&bytes)
        .map_err(|error| format!("failed to send launcher request: {error}"))?;
    writer
        .flush()
        .map_err(|error| format!("failed to flush launcher request: {error}"))?;

    let mut reader = BufReader::new(&stream).take(MAX_RESPONSE_BYTES as u64);
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .map_err(|error| format!("failed to read launcher response: {error}"))?;
    if read == 0 {
        return Err("daemon closed the control connection without a response".into());
    }
    if read == MAX_RESPONSE_BYTES && !line.ends_with('\n') {
        return Err(format!(
            "launcher response exceeds {MAX_RESPONSE_BYTES} bytes without a newline"
        ));
    }
    let response: Response = serde_json::from_str(line.trim_end())
        .map_err(|error| format!("invalid launcher response: {error}"))?;
    if response.protocol_version() != PROTOCOL_VERSION {
        return Err(format!(
            "daemon returned unsupported protocol_version {} (expected {PROTOCOL_VERSION})",
            response.protocol_version()
        ));
    }
    match response {
        Response::AppRoute { .. } => Ok(()),
        Response::Error { message, .. } => {
            Err(format!("daemon rejected launcher request: {message}"))
        }
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_socket(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = env::temp_dir().join(format!(
            "splitun-launch-test-{}-{name}-{}.sock",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_file(&path);
        path
    }

    fn serve_once(response: Response) -> (PathBuf, std::thread::JoinHandle<String>) {
        let path = temp_socket("server");
        let listener = UnixListener::bind(&path).unwrap();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut writer = &stream;
            let mut bytes = serde_json::to_vec(&response).unwrap();
            bytes.push(b'\n');
            writer.write_all(&bytes).unwrap();
            writer.flush().unwrap();
            line
        });
        (path, handle)
    }

    #[test]
    fn join_app_sends_absolute_exe_path_and_accepts_route() {
        let (path, server) = serve_once(Response::app_route(None));
        join_app(&path, Path::new("/usr/bin/curl"), true).unwrap();
        let line = server.join().unwrap();
        let request: Request = serde_json::from_str(line.trim_end()).unwrap();
        match request {
            Request::JoinApp { exe_path, .. } => {
                assert_eq!(exe_path, "/usr/bin/curl");
            }
            other => panic!("expected join_app request, got {other:?}"),
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn join_app_surfaces_daemon_errors() {
        let (path, server) = serve_once(Response::error("denied"));
        let error = join_app(&path, Path::new("/usr/bin/curl"), true).unwrap_err();
        assert!(error.contains("denied"), "{error}");
        server.join().unwrap();
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn join_app_runs_directly_without_a_daemon_socket() {
        let path = temp_socket("missing");
        join_app(&path, Path::new("/usr/bin/curl"), true).unwrap();
    }

    #[test]
    fn script_is_classified_by_its_shebang_interpreter() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_socket("script").with_extension("sh");
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let exe = proc_exe_path(&path).unwrap();
        assert_eq!(exe, fs::canonicalize("/bin/sh").unwrap());
        let _ = fs::remove_file(&path);
    }
    #[test]
    fn explicit_socket_missing_is_an_error() {
        let path = temp_socket("missing-explicit");
        let error = join_app(&path, Path::new("/usr/bin/curl"), false).unwrap_err();
        assert!(error.contains("not available"), "{error}");
    }

    #[test]
    fn non_executable_path_is_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_socket("notexec").with_extension("bin");
        fs::write(&path, "data").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let error = resolve_executable(path.as_os_str()).unwrap_err();
        assert!(error.contains("not an executable"), "{error}");
        let _ = fs::remove_file(&path);
    }
    #[test]
    fn refused_default_socket_runs_directly_only_when_allowed() {
        let path = temp_socket("refused");
        let listener = UnixListener::bind(&path).unwrap();
        drop(listener);
        join_app(&path, Path::new("/usr/bin/curl"), true).unwrap();
        let error = join_app(&path, Path::new("/usr/bin/curl"), false).unwrap_err();
        assert!(error.contains("not available"), "{error}");
        let _ = fs::remove_file(&path);
    }
}
