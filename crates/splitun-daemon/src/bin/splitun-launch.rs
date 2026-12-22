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

use splitun_protocol::{PROTOCOL_VERSION, Request, Response, RuleAction, validate_flatpak_id};

const DEFAULT_SOCKET_PATH: &str = "/run/splitun/control.sock";
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const USAGE: &str = "\
Usage: splitun-launch [--socket PATH] [--] COMMAND [ARGS...]

Ask the running SplitTun daemon to classify COMMAND by its app rules, then
replace this process with COMMAND so the process and its children inherit the
selected cgroup. Classification works before a VPN connection is established
and while it is being set up; the cgroup starts applying once connected.
Without a running daemon or a matching app rule the command runs directly.
With the default control socket, a missing or refused socket means no daemon is
available and the command runs directly; any other connection error (such as
permission denied) fails without executing COMMAND. An explicitly given
--socket must be available; otherwise the launcher fails without executing
COMMAND. COMMAND is classified like execvp: shebang scripts by their first
interpreter, ELF binaries as themselves, and other executables through /bin/sh.
COMMAND can be `flatpak run <app-id>`; the daemon then matches `flatpak` rules
by the Flatpak application ID as well as executable rules by `/usr/bin/flatpak`.";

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
    let cwd = env::current_dir()
        .map_err(|error| format!("cannot determine current directory: {error}"))?;
    let target = classify_executable(&executable, &cwd)?;
    let flatpak_id = if is_flatpak_command(&args.command, &executable) {
        flatpak_app_id(&args.args)
    } else {
        None
    };
    let route = join_app(
        &args.socket,
        &target.proc_exe,
        flatpak_id.as_deref(),
        !args.socket_explicit,
    )?;

    let mut command = if flatpak_id.is_some()
        && route.is_some()
        && let Some(mask_dir) = flatpak_scope_mask_dir()
    {
        // `flatpak run` asks the systemd user manager to move itself into a
        // transient app-flatpak-*.scope cgroup. That would override the
        // SplitTun cgroup chosen above and make the rule ineffective. Hide the
        // user manager socket inside a private mount namespace so Flatpak
        // skips the transient scope (it treats that as non-fatal) and the app
        // inherits the SplitTun cgroup.
        let bwrap = find_in_path(OsStr::new("bwrap")).ok_or_else(|| {
            "Flatpak app rules require bubblewrap (bwrap) to keep the app in the SplitTun cgroup; install bubblewrap".to_string()
        })?;
        masked_flatpak_command(&bwrap, &mask_dir, &executable, target.kind, &args.args)
    } else {
        match target.kind {
            ExecKind::Direct => {
                let mut command = Command::new(&executable);
                command.arg0(&args.command);
                command.args(&args.args);
                command
            }
            ExecKind::ShellFallback => {
                // Match execvp: execve returns ENOEXEC for a file that is neither
                // a shebang script nor a native binary, so run it through
                // /bin/sh with the file path as the script argument.
                let mut command = Command::new("/bin/sh");
                command.arg(&executable);
                command.args(&args.args);
                command
            }
        }
    };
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
/// `classify_executable`.
fn resolve_executable(command: &OsStr) -> Result<PathBuf, String> {
    if command.as_bytes().contains(&b'/') {
        let path = PathBuf::from(command);
        if !is_executable_file(&path) {
            return Err(format!("not an executable file: {}", path.display()));
        }
        return fs::canonicalize(&path)
            .map_err(|error| format!("cannot resolve executable {}: {error}", path.display()));
    }

    let candidate = find_in_path(command)
        .ok_or_else(|| format!("command not found in PATH: {}", command.to_string_lossy()))?;
    fs::canonicalize(&candidate)
        .map_err(|error| format!("cannot resolve executable {}: {error}", candidate.display()))
}

/// Find an executable on PATH without canonicalizing it.
fn find_in_path(command: &OsStr) -> Option<PathBuf> {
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
            return Some(candidate);
        }
    }
    None
}

fn is_flatpak_command(command: &OsStr, executable: &Path) -> bool {
    Path::new(command).file_name() == Some(OsStr::new("flatpak"))
        || executable.file_name() == Some(OsStr::new("flatpak"))
}

/// Directory of the systemd user manager socket that `flatpak run` checks
/// before creating its `app-flatpak-*.scope`. Returns `None` when the socket
/// is absent: Flatpak then skips the scope on its own without our namespace.
fn flatpak_scope_mask_dir() -> Option<PathBuf> {
    // SAFETY: getuid only reads the calling process's real UID.
    let uid = unsafe { libc::getuid() };
    let directory = PathBuf::from(format!("/run/user/{uid}/systemd"));
    directory.join("private").exists().then_some(directory)
}

/// Build the `bwrap` command that masks the systemd user manager and then
/// executes Flatpak, preserving the original command arguments.
fn masked_flatpak_command(
    bwrap: &Path,
    mask_dir: &Path,
    executable: &Path,
    kind: ExecKind,
    args: &[OsString],
) -> Command {
    let mut command = Command::new(bwrap);
    command.arg("--dev-bind").arg("/").arg("/");
    command.arg("--tmpfs").arg(mask_dir);
    command.arg("--");
    match kind {
        ExecKind::Direct => {
            command.arg(executable);
        }
        ExecKind::ShellFallback => {
            command.arg("/bin/sh").arg(executable);
        }
    }
    command.args(args);
    command
}

const SHEBANG_LIMIT: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecKind {
    /// The kernel executes the file itself (ELF, or a shebang script).
    Direct,
    /// execve would return ENOEXEC, so execvp runs the file through /bin/sh.
    ShellFallback,
}

#[derive(Debug)]
struct ExecTarget {
    /// Path `/proc/<pid>/exe` reports after exec.
    proc_exe: PathBuf,
    kind: ExecKind,
}

/// Classify an executable the way the kernel and execvp execute it:
/// - a shebang script runs through its first interpreter; relative
///   interpreter paths are resolved against the launcher's cwd;
/// - an ELF file is reported as itself;
/// - any other executable fails execve with ENOEXEC, so execvp runs it
///   through `/bin/sh` (the launcher mirrors that fallback when executing).
///
/// An executable whose header cannot be read is assumed to be a native binary
/// (a script needs read permission for its interpreter anyway). Linux limits
/// the shebang header to its 256-byte buffer, whose last byte is reserved for
/// the terminator; an interpreter name truncated at that boundary is rejected
/// instead of being guessed.
fn classify_executable(executable: &Path, cwd: &Path) -> Result<ExecTarget, String> {
    let metadata = match fs::metadata(executable) {
        Ok(metadata) => metadata,
        Err(_) => {
            return Ok(ExecTarget {
                proc_exe: executable.to_path_buf(),
                kind: ExecKind::Direct,
            });
        }
    };
    if !metadata.is_file() {
        return Err(format!("not a regular file: {}", executable.display()));
    }
    let mut file = match fs::File::open(executable) {
        Ok(file) => file,
        Err(_) => {
            return Ok(ExecTarget {
                proc_exe: executable.to_path_buf(),
                kind: ExecKind::Direct,
            });
        }
    };
    let mut head = [0u8; SHEBANG_LIMIT];
    let read = match file.read(&mut head) {
        Ok(read) => read,
        Err(_) => {
            return Ok(ExecTarget {
                proc_exe: executable.to_path_buf(),
                kind: ExecKind::Direct,
            });
        }
    };
    let head = &head[..read];
    if head.starts_with(b"#!") {
        return classify_shebang(executable, head, cwd);
    }
    if head.starts_with(b"\x7fELF") {
        return Ok(ExecTarget {
            proc_exe: executable.to_path_buf(),
            kind: ExecKind::Direct,
        });
    }
    Ok(ExecTarget {
        proc_exe: shell_interpreter()?,
        kind: ExecKind::ShellFallback,
    })
}

fn classify_shebang(executable: &Path, head: &[u8], cwd: &Path) -> Result<ExecTarget, String> {
    // Linux reads the header into a 256-byte buffer and overwrites its last
    // byte with NUL, so bytes past that point never participate in parsing.
    let truncated = head.len() == SHEBANG_LIMIT;
    let parse = if truncated {
        &head[..SHEBANG_LIMIT - 1]
    } else {
        head
    };
    let rest = &parse[2..];
    let line_end = rest
        .iter()
        .position(|byte| *byte == b'\n' || *byte == 0)
        .unwrap_or(rest.len());
    let line = &rest[..line_end];
    let trimmed = line
        .iter()
        .position(|byte| *byte != b' ' && *byte != b'\t')
        .map(|start| &line[start..])
        .unwrap_or(&[]);
    let name_end = trimmed
        .iter()
        .position(|byte| *byte == b' ' || *byte == b'\t')
        .unwrap_or(trimmed.len());
    if name_end == 0 {
        // No interpreter name: the kernel returns ENOEXEC, which makes execvp
        // fall back to /bin/sh.
        return Ok(ExecTarget {
            proc_exe: shell_interpreter()?,
            kind: ExecKind::ShellFallback,
        });
    }
    if truncated && line_end == rest.len() && name_end == trimmed.len() {
        return Err(format!(
            "shebang interpreter name in {} is truncated at {SHEBANG_LIMIT} bytes",
            executable.display()
        ));
    }
    let interpreter = PathBuf::from(OsStr::from_bytes(&trimmed[..name_end]));
    let interpreter = if interpreter.is_absolute() {
        interpreter
    } else {
        cwd.join(interpreter)
    };
    let resolved = fs::canonicalize(&interpreter).map_err(|error| {
        format!(
            "cannot resolve script interpreter {}: {error}",
            interpreter.display()
        )
    })?;
    Ok(ExecTarget {
        proc_exe: resolved,
        kind: ExecKind::Direct,
    })
}

fn shell_interpreter() -> Result<PathBuf, String> {
    fs::canonicalize("/bin/sh").map_err(|error| format!("cannot resolve /bin/sh: {error}"))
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
    flatpak_id: Option<&str>,
    allow_direct_without_daemon: bool,
) -> Result<Option<RuleAction>, String> {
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
                // Only a missing or refused default socket proves there is no
                // daemon and therefore no VPN session. Other errors (such as
                // PermissionDenied) fail closed below: a daemon may own the
                // session and its app rules even when we cannot reach it.
                return Ok(None);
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
        flatpak_id: flatpak_id.map(str::to_owned),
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
        Response::AppRoute { action, .. } => Ok(action),
        Response::Error { message, .. } => {
            Err(format!("daemon rejected launcher request: {message}"))
        }
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

/// Return the Flatpak application ID from `flatpak [global options] run ...`.
/// Returns `None` for other flatpak commands and for malformed arguments so
/// the launcher can still fall back to executable-based app rules.
fn flatpak_app_id(args: &[OsString]) -> Option<String> {
    let tokens: Vec<&str> = args
        .iter()
        .map(|argument| argument.to_str())
        .collect::<Option<_>>()?;
    let mut index = 0;
    while index < tokens.len() {
        let token = tokens[index];
        if token == "run" {
            index += 1;
            break;
        }
        if token.starts_with('-') {
            index += 1;
            if !token.contains('=') && flatpak_option_takes_value(token) {
                index += 1;
            }
            continue;
        }
        return None;
    }
    while index < tokens.len() {
        let token = tokens[index];
        if token.starts_with('-') {
            index += 1;
            if !token.contains('=') && flatpak_option_takes_value(token) {
                index += 1;
            }
            continue;
        }
        return validate_flatpak_id(token).ok().map(|()| token.to_owned());
    }
    None
}

fn flatpak_option_takes_value(option: &str) -> bool {
    matches!(
        option,
        "--installation"
            | "--arch"
            | "--command"
            | "--cwd"
            | "--branch"
            | "--runtime"
            | "--runtime-version"
            | "--commit"
            | "--runtime-commit"
            | "--parent-pid"
            | "--app-path"
            | "--app-fd"
            | "--usr-path"
            | "--usr-fd"
            | "--env-fd"
            | "--bind-fd"
            | "--ro-bind-fd"
            | "--instance-id-fd"
            | "--share"
            | "--unshare"
            | "--share-if"
            | "--socket"
            | "--nosocket"
            | "--socket-if"
            | "--device"
            | "--nodevice"
            | "--device-if"
            | "--allow"
            | "--disallow"
            | "--allow-if"
            | "--filesystem"
            | "--nofilesystem"
            | "--env"
            | "--unset-env"
            | "--own-name"
            | "--talk-name"
            | "--no-talk-name"
            | "--system-own-name"
            | "--system-talk-name"
            | "--system-no-talk-name"
            | "--a11y-own-name"
            | "--add-policy"
            | "--remove-policy"
            | "--usb"
            | "--nousb"
            | "--usb-list"
            | "--usb-list-file"
            | "--persist"
    )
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

    fn temp_executable(name: &str, content: &[u8]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_socket(name).with_extension("bin");
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn canonical(path: &Path) -> PathBuf {
        fs::canonicalize(path).unwrap()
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
        assert_eq!(
            join_app(&path, Path::new("/usr/bin/curl"), None, true).unwrap(),
            None
        );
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
    fn join_app_sends_flatpak_identity() {
        let (path, server) = serve_once(Response::app_route(Some(RuleAction::Vpn)));
        assert_eq!(
            join_app(
                &path,
                Path::new("/usr/bin/flatpak"),
                Some("org.mozilla.firefox"),
                true,
            )
            .unwrap(),
            Some(RuleAction::Vpn)
        );
        let line = server.join().unwrap();
        let request: Request = serde_json::from_str(line.trim_end()).unwrap();
        match request {
            Request::JoinApp {
                exe_path,
                flatpak_id,
                ..
            } => {
                assert_eq!(exe_path, "/usr/bin/flatpak");
                assert_eq!(flatpak_id.as_deref(), Some("org.mozilla.firefox"));
            }
            other => panic!("expected join_app request, got {other:?}"),
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn flatpak_app_id_is_extracted_from_run_commands() {
        let args = |values: &[&str]| values.iter().map(OsString::from).collect::<Vec<OsString>>();
        assert_eq!(
            flatpak_app_id(&args(&["run", "org.mozilla.firefox"])),
            Some("org.mozilla.firefox".to_owned())
        );
        assert_eq!(
            flatpak_app_id(&args(&[
                "--user",
                "run",
                "--branch=stable",
                "org.mozilla.firefox"
            ])),
            Some("org.mozilla.firefox".to_owned())
        );
        assert_eq!(
            flatpak_app_id(&args(&[
                "run",
                "--command",
                "firefox",
                "org.mozilla.firefox"
            ])),
            Some("org.mozilla.firefox".to_owned())
        );
        assert_eq!(flatpak_app_id(&args(&["list"])), None);
        assert_eq!(flatpak_app_id(&args(&["run", "firefox"])), None);
        assert_eq!(flatpak_app_id(&args(&["run"])), None);
    }

    #[test]
    fn masked_flatpak_command_hides_systemd_and_keeps_arguments() {
        let args = vec![OsString::from("run"), OsString::from("org.mozilla.firefox")];
        for (kind, expected) in [
            (
                ExecKind::Direct,
                vec![
                    "--dev-bind",
                    "/",
                    "/",
                    "--tmpfs",
                    "/run/user/1000/systemd",
                    "--",
                    "/usr/bin/flatpak",
                    "run",
                    "org.mozilla.firefox",
                ],
            ),
            (
                ExecKind::ShellFallback,
                vec![
                    "--dev-bind",
                    "/",
                    "/",
                    "--tmpfs",
                    "/run/user/1000/systemd",
                    "--",
                    "/bin/sh",
                    "/usr/bin/flatpak",
                    "run",
                    "org.mozilla.firefox",
                ],
            ),
        ] {
            let command = masked_flatpak_command(
                Path::new("/usr/bin/bwrap"),
                Path::new("/run/user/1000/systemd"),
                Path::new("/usr/bin/flatpak"),
                kind,
                &args,
            );
            assert_eq!(command.get_program(), OsStr::new("/usr/bin/bwrap"));
            let actual: Vec<_> = command
                .get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn flatpak_command_is_detected_from_the_requested_name() {
        assert!(is_flatpak_command(
            OsStr::new("flatpak"),
            Path::new("/usr/bin/flatpak")
        ));
        assert!(is_flatpak_command(
            OsStr::new("/usr/bin/flatpak"),
            Path::new("/usr/bin/distrobox-host-exec")
        ));
        assert!(!is_flatpak_command(
            OsStr::new("firefox"),
            Path::new("/usr/bin/firefox")
        ));
    }

    #[test]
    fn join_app_surfaces_daemon_errors() {
        let (path, server) = serve_once(Response::error("denied"));
        let error = join_app(&path, Path::new("/usr/bin/curl"), None, true).unwrap_err();
        assert!(error.contains("denied"), "{error}");
        server.join().unwrap();
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn join_app_runs_directly_without_a_daemon_socket() {
        let path = temp_socket("missing");
        assert_eq!(
            join_app(&path, Path::new("/usr/bin/curl"), None, true).unwrap(),
            None
        );
    }

    #[test]
    fn script_is_classified_by_its_shebang_interpreter() {
        let path = temp_executable("script", b"#!/bin/sh\nexit 0\n");
        let target = classify_executable(&path, Path::new("/")).unwrap();
        assert_eq!(target.proc_exe, canonical(Path::new("/bin/sh")));
        assert_eq!(target.kind, ExecKind::Direct);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn no_shebang_executable_is_classified_as_bin_sh() {
        // execve rejects this file with ENOEXEC; execvp then runs /bin/sh, so
        // /proc/<pid>/exe is /bin/sh and /bin/sh app rules must match.
        let path = temp_executable("plain", b"echo hi\n");
        let target = classify_executable(&path, Path::new("/")).unwrap();
        assert_eq!(target.proc_exe, canonical(Path::new("/bin/sh")));
        assert_eq!(target.kind, ExecKind::ShellFallback);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn elf_executable_is_classified_as_itself() {
        let path = temp_executable("fake-elf", b"\x7fELF\x02\x01\x01\x00rest");
        let path = canonical(&path);
        let target = classify_executable(&path, Path::new("/")).unwrap();
        assert_eq!(target.proc_exe, path);
        assert_eq!(target.kind, ExecKind::Direct);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn relative_shebang_interpreter_is_resolved_against_cwd() {
        use std::os::unix::fs::PermissionsExt;

        let directory = temp_socket("relative-dir");
        fs::create_dir_all(&directory).unwrap();
        let interpreter = directory.join("interp");
        fs::write(&interpreter, b"\x7fELFfake").unwrap();
        fs::set_permissions(&interpreter, fs::Permissions::from_mode(0o755)).unwrap();
        let link = directory.join("interp-link");
        std::os::unix::fs::symlink(&interpreter, &link).unwrap();
        let script = directory.join("script");
        fs::write(&script, b"#! ./interp-link -e\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let target = classify_executable(&script, &directory).unwrap();
        assert_eq!(target.proc_exe, canonical(&interpreter));
        assert_eq!(target.kind, ExecKind::Direct);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn long_shebang_argument_does_not_truncate_interpreter() {
        let mut content = b"#!/bin/sh ".to_vec();
        content.extend_from_slice(&[b'x'; 400]);
        content.push(b'\n');
        let path = temp_executable("long-shebang", &content);

        let target = classify_executable(&path, Path::new("/")).unwrap();
        assert_eq!(target.proc_exe, canonical(Path::new("/bin/sh")));
        assert_eq!(target.kind, ExecKind::Direct);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn truncated_shebang_interpreter_is_rejected() {
        let mut content = b"#!/".to_vec();
        content.extend_from_slice(&[b'x'; 400]);
        let path = temp_executable("truncated-shebang", &content);

        let error = classify_executable(&path, Path::new("/")).unwrap_err();
        assert!(error.contains("truncated"), "{error}");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn shebang_without_interpreter_falls_back_to_bin_sh() {
        let path = temp_executable("empty-shebang", b"#!\n");
        let target = classify_executable(&path, Path::new("/")).unwrap();
        assert_eq!(target.proc_exe, canonical(Path::new("/bin/sh")));
        assert_eq!(target.kind, ExecKind::ShellFallback);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn explicit_socket_missing_is_an_error() {
        let path = temp_socket("missing-explicit");
        let error = join_app(&path, Path::new("/usr/bin/curl"), None, false).unwrap_err();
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
        assert_eq!(
            join_app(&path, Path::new("/usr/bin/curl"), None, true).unwrap(),
            None
        );
        let error = join_app(&path, Path::new("/usr/bin/curl"), None, false).unwrap_err();
        assert!(error.contains("not available"), "{error}");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unexpected_default_socket_error_fails_closed() {
        // Only a missing or refused socket proves there is no daemon. A
        // PermissionDenied-style error must not silently run the target
        // outside the session's app rules.
        let path = temp_socket("not-a-directory");
        fs::write(&path, b"file").unwrap();
        let nested = path.join("control.sock");
        let error = join_app(&nested, Path::new("/usr/bin/curl"), None, true).unwrap_err();
        assert!(error.contains("failed to connect"), "{error}");
        let _ = fs::remove_file(&path);
    }
}
