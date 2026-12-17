//! Minimal UDS client for the daemon's NDJSON control protocol.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use splitun_protocol::{DaemonState, LogEntry, PROTOCOL_VERSION, Request, Response};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_SOCKET_PATH: &str = "/run/splitun/control.sock";

#[derive(Debug, Clone)]
pub enum ClientError {
    /// The daemon could not be reached or timed out.
    Unavailable(String),
    /// The daemon answered with an `error` response.
    Rejected(String),
    /// The daemon returned an unexpected or malformed response.
    Protocol(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(message) | Self::Rejected(message) | Self::Protocol(message) => {
                f.write_str(message)
            }
        }
    }
}

impl std::error::Error for ClientError {}

#[derive(Clone)]
pub struct DaemonClient {
    socket: PathBuf,
    timeout: Duration,
}

impl DaemonClient {
    pub fn new(socket: PathBuf) -> Self {
        Self {
            socket,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    pub fn socket(&self) -> &PathBuf {
        &self.socket
    }

    #[cfg(test)]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub async fn request(&self, request: &Request) -> Result<Response, ClientError> {
        tokio::time::timeout(self.timeout, self.request_inner(request))
            .await
            .map_err(|_| ClientError::Unavailable("daemon request timed out".into()))?
    }

    async fn request_inner(&self, request: &Request) -> Result<Response, ClientError> {
        let stream = UnixStream::connect(&self.socket).await.map_err(|error| {
            ClientError::Unavailable(format!(
                "failed to connect to daemon socket {}: {error}",
                self.socket.display()
            ))
        })?;
        let mut encoded = serde_json::to_vec(request)
            .map_err(|error| ClientError::Protocol(format!("failed to encode request: {error}")))?;
        let (read_half, mut writer) = stream.into_split();
        writer.write_all(&encoded).await.map_err(|error| {
            ClientError::Unavailable(format!("failed to send request: {error}"))
        })?;
        writer.write_all(b"\n").await.map_err(|error| {
            ClientError::Unavailable(format!("failed to send request: {error}"))
        })?;
        writer.flush().await.map_err(|error| {
            ClientError::Unavailable(format!("failed to flush request: {error}"))
        })?;
        encoded.zeroize();

        let mut reader = BufReader::new(read_half);
        let line = read_limited_line(&mut reader).await?;
        let response: Response = serde_json::from_slice(&line)
            .map_err(|error| ClientError::Protocol(format!("invalid daemon response: {error}")))?;
        ensure_protocol_version(&response)?;
        match response {
            Response::Error { message, .. } => Err(ClientError::Rejected(message)),
            other => Ok(other),
        }
    }
}

use zeroize::Zeroize;

fn ensure_protocol_version(response: &Response) -> Result<(), ClientError> {
    if response.protocol_version() != PROTOCOL_VERSION {
        return Err(ClientError::Protocol(format!(
            "daemon returned unsupported protocol_version {} (expected {PROTOCOL_VERSION})",
            response.protocol_version()
        )));
    }
    Ok(())
}

/// Read one newline-terminated line without buffering more than `limit` bytes
/// of content. Returns `None` at EOF before a new line starts; strips LF/CRLF.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Vec<u8>>, ClientError> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|error| {
            ClientError::Unavailable(format!("failed to read daemon response: {error}"))
        })?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(line));
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let payload = newline.unwrap_or(available.len());
        // A trailing CR before the LF is part of the line terminator, not the
        // content, even when it arrived in an earlier chunk.
        let content_len = if newline.is_some() {
            let mut content_len = line.len() + payload;
            let trailing_cr = if payload > 0 {
                available[payload - 1] == b'\r'
            } else {
                line.last() == Some(&b'\r')
            };
            if trailing_cr && content_len > 0 {
                content_len -= 1;
            }
            content_len
        } else {
            line.len() + payload
        };
        if content_len > limit {
            return Err(ClientError::Protocol("daemon response is too large".into()));
        }
        line.extend_from_slice(&available[..payload]);
        reader.consume(payload + usize::from(newline.is_some()));
        if newline.is_some() {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Some(line));
        }
    }
}

async fn read_limited_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, ClientError> {
    match read_bounded_line(reader, MAX_RESPONSE_BYTES).await? {
        Some(line) => Ok(line),
        None => Err(ClientError::Unavailable(
            "daemon closed the connection without a response".into(),
        )),
    }
}

/// Streaming connection to the daemon's log broadcast.
pub struct LogSubscription {
    _writer: OwnedWriteHalf,
    reader: BufReader<OwnedReadHalf>,
}

impl LogSubscription {
    pub async fn open(client: &DaemonClient) -> Result<Self, ClientError> {
        tokio::time::timeout(client.timeout, Self::open_inner(client))
            .await
            .map_err(|_| ClientError::Unavailable("log subscription timed out".into()))?
    }

    async fn open_inner(client: &DaemonClient) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(&client.socket).await.map_err(|error| {
            ClientError::Unavailable(format!(
                "failed to connect to daemon socket {}: {error}",
                client.socket.display()
            ))
        })?;
        let (read_half, mut write_half) = stream.into_split();
        let request = Request::SubscribeLogs {
            protocol_version: PROTOCOL_VERSION,
        };
        let mut encoded = serde_json::to_vec(&request)
            .map_err(|error| ClientError::Protocol(format!("failed to encode request: {error}")))?;
        encoded.push(b'\n');
        write_half.write_all(&encoded).await.map_err(|error| {
            ClientError::Unavailable(format!("failed to send request: {error}"))
        })?;
        write_half.flush().await.map_err(|error| {
            ClientError::Unavailable(format!("failed to flush request: {error}"))
        })?;
        let mut reader = BufReader::new(read_half);
        let line = read_line_from(&mut reader).await?;
        let response: Response = serde_json::from_slice(&line)
            .map_err(|error| ClientError::Protocol(format!("invalid daemon response: {error}")))?;
        ensure_protocol_version(&response)?;
        match response {
            Response::Ok { .. } => Ok(Self {
                _writer: write_half,
                reader,
            }),
            Response::Error { message, .. } => Err(ClientError::Rejected(message)),
            other => Err(ClientError::Protocol(format!(
                "unexpected daemon response to log subscription: {other:?}"
            ))),
        }
    }

    /// Next log entry, or `None` when the daemon closed the stream.
    pub async fn next(&mut self) -> Result<Option<LogEntry>, ClientError> {
        let line = read_line_from(&mut self.reader).await?;
        if line.is_empty() {
            return Ok(None);
        }
        let response: Response = serde_json::from_slice(&line)
            .map_err(|error| ClientError::Protocol(format!("invalid daemon log: {error}")))?;
        ensure_protocol_version(&response)?;
        match response {
            Response::Log { entry, .. } => Ok(Some(entry)),
            Response::Error { message, .. } => Err(ClientError::Rejected(message)),
            other => Err(ClientError::Protocol(format!(
                "unexpected daemon log message: {other:?}"
            ))),
        }
    }
}

async fn read_line_from<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, ClientError> {
    Ok(read_bounded_line(reader, MAX_RESPONSE_BYTES)
        .await?
        .unwrap_or_default())
}

/// Streaming connection to the daemon's state broadcast.
pub struct StateSubscription {
    _writer: OwnedWriteHalf,
    reader: BufReader<OwnedReadHalf>,
}

impl StateSubscription {
    pub async fn open(client: &DaemonClient) -> Result<Self, ClientError> {
        tokio::time::timeout(client.timeout, Self::open_inner(client))
            .await
            .map_err(|_| ClientError::Unavailable("state subscription timed out".into()))?
    }

    async fn open_inner(client: &DaemonClient) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(&client.socket).await.map_err(|error| {
            ClientError::Unavailable(format!(
                "failed to connect to daemon socket {}: {error}",
                client.socket.display()
            ))
        })?;
        let (read_half, mut write_half) = stream.into_split();
        let request = Request::SubscribeState {
            protocol_version: PROTOCOL_VERSION,
        };
        let mut encoded = serde_json::to_vec(&request)
            .map_err(|error| ClientError::Protocol(format!("failed to encode request: {error}")))?;
        encoded.push(b'\n');
        write_half.write_all(&encoded).await.map_err(|error| {
            ClientError::Unavailable(format!("failed to send request: {error}"))
        })?;
        write_half.flush().await.map_err(|error| {
            ClientError::Unavailable(format!("failed to flush request: {error}"))
        })?;
        let mut reader = BufReader::new(read_half);
        let line = read_line_from(&mut reader).await?;
        if line.is_empty() {
            return Err(ClientError::Unavailable(
                "daemon closed the state subscription during setup".into(),
            ));
        }
        let response: Response = serde_json::from_slice(&line)
            .map_err(|error| ClientError::Protocol(format!("invalid daemon response: {error}")))?;
        ensure_protocol_version(&response)?;
        match response {
            Response::Ok { .. } => Ok(Self {
                _writer: write_half,
                reader,
            }),
            Response::Error { message, .. } => Err(ClientError::Rejected(message)),
            other => Err(ClientError::Protocol(format!(
                "unexpected daemon response to state subscription: {other:?}"
            ))),
        }
    }

    /// Next daemon state snapshot, or `None` when the daemon closed the stream.
    pub async fn next(&mut self) -> Result<Option<DaemonState>, ClientError> {
        let line = read_line_from(&mut self.reader).await?;
        if line.is_empty() {
            return Ok(None);
        }
        let response: Response = serde_json::from_slice(&line)
            .map_err(|error| ClientError::Protocol(format!("invalid daemon state: {error}")))?;
        ensure_protocol_version(&response)?;
        match response {
            Response::State { state, .. } => Ok(Some(state)),
            Response::Error { message, .. } => Err(ClientError::Rejected(message)),
            other => Err(ClientError::Protocol(format!(
                "unexpected daemon state message: {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::*;
    use splitun_protocol::{ConnectionInfo, ConnectionState, LogEntry};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    fn temp_socket(name: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "splitun-web-test-{}-{name}-{}.sock",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[tokio::test]
    async fn request_round_trips_and_rejects_errors() {
        let path = temp_socket("request");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let _: Request = serde_json::from_str(&line).unwrap();
            let response = format!(
                "{}\n",
                serde_json::to_string(&Response::status(ConnectionState::Idle)).unwrap()
            );
            let mut stream = reader.into_inner();
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();

            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let response = format!(
                "{}\n",
                serde_json::to_string(&Response::error("nope")).unwrap()
            );
            let mut stream = reader.into_inner();
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
        });
        let client = DaemonClient::new(path.clone()).with_timeout(Duration::from_secs(2));
        let request = Request::Status {
            protocol_version: PROTOCOL_VERSION,
        };
        let response = client.request(&request).await.unwrap();
        assert_eq!(response, Response::status(ConnectionState::Idle));
        let error = client.request(&request).await.unwrap_err();
        assert!(matches!(error, ClientError::Rejected(message) if message == "nope"));
        server.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn log_subscription_streams_entries() {
        let path = temp_socket("logs");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let _: Request = serde_json::from_str(&line).unwrap();
            let mut stream = reader.into_inner();
            let mut bytes = serde_json::to_vec(&Response::ok()).unwrap();
            bytes.push(b'\n');
            let entry = LogEntry {
                seq: 1,
                timestamp_ms: 10,
                level: "INFO".into(),
                target: "test".into(),
                message: "hello".into(),
            };
            bytes.extend(serde_json::to_vec(&Response::log(entry)).unwrap());
            bytes.push(b'\n');
            stream.write_all(&bytes).await.unwrap();
            stream.flush().await.unwrap();
        });
        let client = DaemonClient::new(path.clone()).with_timeout(Duration::from_secs(2));
        let mut subscription = LogSubscription::open(&client).await.unwrap();
        let entry = subscription.next().await.unwrap().unwrap();
        assert_eq!(entry.message, "hello");
        assert!(subscription.next().await.unwrap().is_none());
        server.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    fn sample_state(state: ConnectionState) -> DaemonState {
        DaemonState {
            connection: ConnectionInfo {
                state,
                profile_id: Some("p1".into()),
                server_url: Some("https://vpn.example.com".into()),
                username: Some("alice".into()),
            },
            kill_switch: true,
            cleanup_pending: false,
            cleanup_errors: Vec::new(),
        }
    }

    #[tokio::test]
    async fn state_subscription_streams_snapshots() {
        let path = temp_socket("state");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let request: Request = serde_json::from_str(&line).unwrap();
            assert!(matches!(request, Request::SubscribeState { .. }));
            let mut stream = reader.into_inner();
            let mut bytes = serde_json::to_vec(&Response::ok()).unwrap();
            bytes.push(b'\n');
            bytes.extend(
                serde_json::to_vec(&Response::state(sample_state(ConnectionState::Connected)))
                    .unwrap(),
            );
            bytes.push(b'\n');
            stream.write_all(&bytes).await.unwrap();
            stream.flush().await.unwrap();
        });
        let client = DaemonClient::new(path.clone()).with_timeout(Duration::from_secs(2));
        let mut subscription = StateSubscription::open(&client).await.unwrap();
        let state = subscription.next().await.unwrap().unwrap();
        assert_eq!(state.connection.state, ConnectionState::Connected);
        assert_eq!(state.connection.profile_id.as_deref(), Some("p1"));
        assert!(subscription.next().await.unwrap().is_none());
        server.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn log_subscription_rejects_a_mismatched_protocol_version() {
        let path = temp_socket("log-version");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let mut stream = reader.into_inner();
            let response = Response::Ok {
                protocol_version: PROTOCOL_VERSION + 1,
            };
            let mut bytes = serde_json::to_vec(&response).unwrap();
            bytes.push(b'\n');
            stream.write_all(&bytes).await.unwrap();
            stream.flush().await.unwrap();
        });
        let client = DaemonClient::new(path.clone()).with_timeout(Duration::from_secs(2));
        let error = match LogSubscription::open(&client).await {
            Ok(_) => panic!("expected a protocol version mismatch"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            ClientError::Protocol(message) if message.contains("protocol_version")
        ));
        server.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn log_subscription_rejects_a_bad_version_in_a_streamed_entry() {
        let path = temp_socket("log-entry-version");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let mut stream = reader.into_inner();
            let mut bytes = serde_json::to_vec(&Response::ok()).unwrap();
            bytes.push(b'\n');
            let entry = LogEntry {
                seq: 1,
                timestamp_ms: 10,
                level: "INFO".into(),
                target: "test".into(),
                message: "hello".into(),
            };
            let bad = Response::Log {
                protocol_version: PROTOCOL_VERSION + 1,
                entry,
            };
            bytes.extend(serde_json::to_vec(&bad).unwrap());
            bytes.push(b'\n');
            stream.write_all(&bytes).await.unwrap();
            stream.flush().await.unwrap();
        });
        let client = DaemonClient::new(path.clone()).with_timeout(Duration::from_secs(2));
        let mut subscription = LogSubscription::open(&client).await.unwrap();
        let error = match subscription.next().await {
            Ok(_) => panic!("expected a protocol version mismatch"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            ClientError::Protocol(message) if message.contains("protocol_version")
        ));
        server.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn bounded_line_reader_limits_without_waiting_for_a_newline() {
        let data = [b'x'; 32];
        let mut reader = BufReader::new(&data[..]);
        let error = read_bounded_line(&mut reader, 8).await.unwrap_err();
        assert!(matches!(error, ClientError::Protocol(_)));

        let data = b"abc\r\nnext\n";
        let mut reader = BufReader::new(&data[..]);
        assert_eq!(
            read_bounded_line(&mut reader, 3).await.unwrap(),
            Some(b"abc".to_vec())
        );
        assert_eq!(
            read_bounded_line(&mut reader, 4).await.unwrap(),
            Some(b"next".to_vec())
        );
        assert!(read_bounded_line(&mut reader, 4).await.unwrap().is_none());
    }
}
