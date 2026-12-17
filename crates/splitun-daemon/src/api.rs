//! Control-socket request parsing and caller authorization.

use std::io;
use std::os::fd::RawFd;

use splitun_protocol::{PROTOCOL_VERSION, Request};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct AuthContext {
    /// Group owning the socket; members may talk to the daemon.
    pub allowed_gid: Option<u32>,
    /// Effective uid of the daemon; the same user (or root) is allowed.
    pub daemon_uid: u32,
}

impl AuthContext {
    pub fn for_listener(listener: &tokio::net::UnixListener) -> Self {
        use std::os::unix::fs::MetadataExt;

        let allowed_gid = listener
            .local_addr()
            .ok()
            .and_then(|addr| addr.as_pathname().map(|path| path.to_path_buf()))
            .and_then(|path| std::fs::metadata(path).ok())
            .map(|metadata| metadata.gid());
        Self {
            allowed_gid,
            // SAFETY: geteuid is a side-effect-free syscall.
            daemon_uid: unsafe { libc::geteuid() },
        }
    }
}

pub fn peer_credentials(fd: RawFd) -> io::Result<PeerCredentials> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the pointer and length refer to a live `ucred` value.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCredentials {
        pid: credentials.pid,
        uid: credentials.uid,
        gid: credentials.gid,
    })
}

/// Supplementary groups of the peer process, read from the socket itself so
/// authorization does not depend on `/proc` visibility or PID stability.
pub fn peer_groups(fd: RawFd) -> io::Result<Vec<u32>> {
    let mut length: libc::socklen_t = 0;
    // SAFETY: a null buffer with zero length is the kernel's size query; it
    // reports ERANGE together with the required length.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERGROUPS,
            std::ptr::null_mut(),
            &mut length,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ERANGE) {
            return Err(error);
        }
    }

    let entry_size = std::mem::size_of::<libc::gid_t>();
    if length == 0 {
        return Ok(Vec::new());
    }
    if !(length as usize).is_multiple_of(entry_size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SO_PEERGROUPS returned a misaligned length",
        ));
    }
    let count = length as usize / entry_size;
    if count > 65536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SO_PEERGROUPS returned too many groups",
        ));
    }

    let mut groups = vec![0 as libc::gid_t; count];
    // SAFETY: the buffer is valid for the duration of the call and `length`
    // describes its size.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERGROUPS,
            groups.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if !(length as usize).is_multiple_of(entry_size) || length as usize > groups.len() * entry_size
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SO_PEERGROUPS returned an invalid length",
        ));
    }
    groups.truncate(length as usize / entry_size);
    Ok(groups.into_iter().collect())
}

pub fn is_authorized(
    peer: &PeerCredentials,
    supplementary_groups: &[u32],
    auth: &AuthContext,
) -> bool {
    if peer.uid == 0 || peer.uid == auth.daemon_uid {
        return true;
    }
    let Some(gid) = auth.allowed_gid else {
        return false;
    };
    if peer.gid == gid {
        return true;
    }
    supplementary_groups.contains(&gid)
}

/// Parse one request line and reject unsupported protocol versions.
pub fn parse_request_line(line: &[u8]) -> Result<Request, String> {
    let request: Request =
        serde_json::from_slice(line).map_err(|e| format!("invalid request: {e}"))?;
    if !request.is_supported() {
        return Err(format!(
            "unsupported protocol_version {} (expected {PROTOCOL_VERSION})",
            request.protocol_version()
        ));
    }
    Ok(request)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;

    use super::*;

    #[test]
    fn uid_zero_is_always_authorized() {
        let auth = AuthContext {
            allowed_gid: Some(9999),
            daemon_uid: 0,
        };
        let peer = PeerCredentials {
            pid: -1,
            uid: 0,
            gid: 1234,
        };
        assert!(is_authorized(&peer, &[], &auth));
    }

    #[test]
    fn primary_gid_is_authorized() {
        let auth = AuthContext {
            allowed_gid: Some(999),
            daemon_uid: 0,
        };
        let peer = PeerCredentials {
            pid: -1,
            uid: 1000,
            gid: 999,
        };
        assert!(is_authorized(&peer, &[], &auth));
    }

    #[test]
    fn supplementary_gid_is_authorized() {
        let auth = AuthContext {
            allowed_gid: Some(999),
            daemon_uid: 0,
        };
        let peer = PeerCredentials {
            pid: -1,
            uid: 1000,
            gid: 1000,
        };
        assert!(is_authorized(&peer, &[27, 999], &auth));
    }

    #[test]
    fn peer_groups_reads_the_peer_group_list() {
        let (stream, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let groups = peer_groups(stream.as_raw_fd()).unwrap();
        let effective_gid = unsafe { libc::getegid() };
        assert!(groups.contains(&effective_gid));
    }

    #[test]
    fn unrelated_user_is_rejected() {
        let auth = AuthContext {
            allowed_gid: Some(999),
            daemon_uid: 0,
        };
        let peer = PeerCredentials {
            pid: i32::MAX,
            uid: 1000,
            gid: 1000,
        };
        assert!(!is_authorized(&peer, &[1000], &auth));
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let err = parse_request_line(br#"{"type":"status","protocol_version":2}"#).unwrap_err();
        assert!(err.contains("protocol_version"), "{err}");
    }

    #[test]
    fn valid_status_is_accepted() {
        let request = parse_request_line(br#"{"type":"status","protocol_version":1}"#).unwrap();
        assert!(matches!(request, Request::Status { .. }));
    }
}
