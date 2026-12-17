//! In-memory structured log ring buffer and broadcast stream for the Web UI.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use splitun_protocol::LogEntry;
use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

const MAX_LOG_ENTRIES: usize = 2000;
const LOG_BROADCAST_CAPACITY: usize = 512;
const MAX_LOG_FILE_BYTES: u64 = 1024 * 1024;

pub struct LogHub {
    buffer: Mutex<VecDeque<LogEntry>>,
    next_seq: AtomicU64,
    sender: broadcast::Sender<LogEntry>,
    file: Mutex<Option<File>>,
    written_bytes: AtomicU64,
}

impl LogHub {
    fn new() -> Self {
        let (sender, _) = broadcast::channel(LOG_BROADCAST_CAPACITY);
        Self {
            buffer: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            next_seq: AtomicU64::new(1),
            sender,
            file: Mutex::new(None),
            written_bytes: AtomicU64::new(0),
        }
    }

    pub fn global() -> &'static Self {
        static HUB: OnceLock<LogHub> = OnceLock::new();
        HUB.get_or_init(Self::new)
    }

    pub fn push(&self, level: &str, target: &str, message: String) -> LogEntry {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or_default();
        let entry = LogEntry {
            seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
            timestamp_ms,
            level: level.to_owned(),
            target: target.to_owned(),
            message,
        };
        {
            let mut buffer = self
                .buffer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if buffer.len() == MAX_LOG_ENTRIES {
                buffer.pop_front();
            }
            buffer.push_back(entry.clone());
        }
        let _ = self.sender.send(entry.clone());
        if let Ok(line) = serde_json::to_string(&entry) {
            let mut file = self
                .file
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(file) = file.as_mut() {
                let bytes = line.len() as u64 + 1;
                let previous = self.written_bytes.fetch_add(bytes, Ordering::Relaxed);
                if previous + bytes > MAX_LOG_FILE_BYTES {
                    let _ = file.set_len(0);
                    self.written_bytes.store(0, Ordering::Relaxed);
                }
                let _ = writeln!(file, "{line}");
            }
        }
        entry
    }

    /// Append new log entries to `path` and load its recent history into the
    /// ring buffer so logs survive daemon restarts.
    pub fn init_persistence(&self, path: &Path, max_entries: usize) -> Result<(), String> {
        let max_entries = max_entries.min(MAX_LOG_ENTRIES);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("failed to create {}: {error}", parent.display()))?;
        }
        // Older log files may contain libopenconnect messages (server URLs,
        // hostnames and IP addresses) or DNS domains. Drop that history once
        // when the privacy-preserving format is first used.
        let privacy_marker = path.with_extension("jsonl.privacy-v2");
        let legacy_history = !privacy_marker.exists();
        let existing = if legacy_history {
            String::new()
        } else {
            fs::read_to_string(path).unwrap_or_default()
        };
        let mut entries: Vec<LogEntry> = existing
            .lines()
            .filter_map(|line| serde_json::from_str::<LogEntry>(line).ok())
            .collect();
        let should_trim = entries.len() > max_entries
            || fs::metadata(path).is_ok_and(|metadata| metadata.len() > MAX_LOG_FILE_BYTES);
        if entries.len() > max_entries {
            entries.drain(..entries.len() - max_entries);
        }
        {
            let mut file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .map_err(|error| format!("failed to open {}: {error}", path.display()))?;
            if should_trim || legacy_history {
                file.set_len(0)
                    .map_err(|error| format!("failed to truncate {}: {error}", path.display()))?;
                for entry in &entries {
                    let line = serde_json::to_string(entry)
                        .map_err(|error| format!("failed to encode log entry: {error}"))?;
                    writeln!(file, "{line}")
                        .map_err(|error| format!("failed to write {}: {error}", path.display()))?;
                }
            }
        }
        if legacy_history {
            let mut marker = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&privacy_marker)
                .map_err(|error| {
                    format!(
                        "failed to create log privacy marker {}: {error}",
                        privacy_marker.display()
                    )
                })?;
            marker.write_all(b"privacy-v2\n").map_err(|error| {
                format!("failed to write {}: {error}", privacy_marker.display())
            })?;
        }
        let file = OpenOptions::new()
            .append(true)
            .open(path)
            .map_err(|error| format!("failed to reopen {}: {error}", path.display()))?;
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        let size = fs::metadata(path)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        self.written_bytes
            .store(size.min(MAX_LOG_FILE_BYTES), Ordering::Relaxed);
        {
            let mut buffer = self
                .buffer
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            buffer.clear();
            for entry in entries {
                let seq = entry.seq;
                buffer.push_back(entry);
                let _ = self.next_seq.fetch_max(seq + 1, Ordering::Relaxed);
            }
        }
        let mut slot = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = Some(file);
        Ok(())
    }

    /// Most recent entries, oldest first.
    pub fn recent(&self, limit: usize) -> Vec<LogEntry> {
        let buffer = self
            .buffer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let limit = limit.min(MAX_LOG_ENTRIES);
        let skip = buffer.len().saturating_sub(limit);
        buffer.iter().skip(skip).cloned().collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.sender.subscribe()
    }
}

pub fn init_persistence(path: &Path, max_entries: usize) -> Result<(), String> {
    LogHub::global().init_persistence(path, max_entries)
}

/// Tracing layer that copies formatted events into the global [`LogHub`].
pub struct LogHubLayer;

impl LogHubLayer {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LogHubLayer {
    fn default() -> Self {
        Self::new()
    }
}

struct FieldVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl FieldVisitor {
    fn new() -> Self {
        Self {
            message: None,
            fields: Vec::new(),
        }
    }

    fn format_field(&mut self, field: &Field, value: String) {
        let name = field.name();
        if name == "message" {
            self.message = Some(value);
        } else if is_sensitive(name) {
            self.fields.push(format!("{name}=<redacted>"));
        } else {
            self.fields.push(format!("{name}={value}"));
        }
    }
}

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.format_field(field, format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.format_field(field, value.to_owned());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.format_field(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.format_field(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.format_field(field, value.to_string());
    }
}

fn is_sensitive(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("password")
        || name.contains("secret")
        || name.contains("vault_key")
        || name.contains("master_key")
        || name.contains("token")
        || name.contains("domain")
        || name.contains("hostname")
        || name.contains("server_url")
        || name.contains("url")
        || name.contains("upstreams")
        || name.contains("address")
        || name.contains("username")
}

impl<S: Subscriber> Layer<S> for LogHubLayer {
    fn on_event(&self, event: &Event<'_>, _context: Context<'_, S>) {
        let mut visitor = FieldVisitor::new();
        event.record(&mut visitor);
        let mut message = visitor.message.unwrap_or_default();
        if !visitor.fields.is_empty() {
            if !message.is_empty() {
                message.push(' ');
            }
            message.push_str(&visitor.fields.join(" "));
        }
        LogHub::global().push(
            event.metadata().level().as_str(),
            event.metadata().target(),
            message,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_keeps_the_most_recent_entries() {
        let hub = LogHub::new();
        for index in 0..(MAX_LOG_ENTRIES + 5) {
            hub.push("INFO", "test", format!("message {index}"));
        }
        let recent = hub.recent(10);
        assert_eq!(recent.len(), 10);
        assert_eq!(
            recent.last().unwrap().message,
            format!("message {}", MAX_LOG_ENTRIES + 4)
        );
        let all = hub.recent(MAX_LOG_ENTRIES + 100);
        assert_eq!(all.len(), MAX_LOG_ENTRIES);
    }

    #[test]
    fn sensitive_field_names_are_redacted() {
        assert!(is_sensitive("password"));
        assert!(is_sensitive("vault_key"));
        assert!(is_sensitive("auth_token"));
        assert!(is_sensitive("domain"));
        assert!(is_sensitive("server_url"));
        assert!(is_sensitive("upstreams"));
    }

    #[test]
    fn persistent_log_file_survives_hub_restart() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("splitun-logs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("daemon.jsonl");
        let hub = LogHub::new();
        hub.init_persistence(&path, 10).unwrap();
        hub.push("INFO", "test", "persisted message".into());
        drop(hub);
        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        let reloaded = LogHub::new();
        reloaded.init_persistence(&path, 10).unwrap();
        let recent = reloaded.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].message, "persisted message");
        assert!(reloaded.recent(10)[0].seq >= 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_log_history_is_discarded_once() {
        let dir = std::env::temp_dir().join(format!(
            "splitun-logs-legacy-history-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("daemon.jsonl");
        let legacy = LogEntry {
            seq: 1,
            timestamp_ms: 0,
            level: "INFO".into(),
            target: "openconnect".into(),
            message: "Connected to 203.0.113.1:443".into(),
        };
        fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&legacy).unwrap()),
        )
        .unwrap();

        let hub = LogHub::new();
        hub.init_persistence(&path, 10).unwrap();
        assert!(hub.recent(10).is_empty());
        hub.push("INFO", "test", "safe message".into());
        drop(hub);

        let reloaded = LogHub::new();
        reloaded.init_persistence(&path, 10).unwrap();
        let recent = reloaded.recent(10);
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].message, "safe message");
        let _ = fs::remove_dir_all(&dir);
    }
}
