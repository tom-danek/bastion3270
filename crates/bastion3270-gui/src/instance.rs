//! Single-instance local IPC for `bastion3270-gui`.
//!
//! When a second `bastion3270-gui` invocation starts with the same profile catalog (for example
//! from a macOS Shortcut / Dock launcher running `bastion3270-gui --profile KB1A --connect`), it
//! forwards a small [`OpenRequest`] over a per-user Unix domain socket (`0600`) to the already
//! running process and exits immediately. The running instance opens a new in-process OS window
//! (or tab) so all windows stay grouped under one application in macOS / Linux window switchers
//! and share a single Tokio runtime and `profiles.toml`.
//!
//! Security boundaries:
//! - Local filesystem socket only (never listens on TCP/IP).
//! - Socket directory is created with mode `0700` and the socket file with mode `0600`.
//! - Requests may only name a *saved profile* (never raw host/port/TLS overrides) and are
//!   hard-capped at [`MAX_REQUEST_BYTES`].

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Hard upper bound on a single IPC request payload (bytes).
pub const MAX_REQUEST_BYTES: usize = 1024;

/// Action forwarded from a secondary CLI launch to the running GUI instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRequest {
    /// Saved profile name to select (`None` keeps the default/current selection).
    pub profile: Option<String>,
    /// Whether to initiate a connection right away.
    pub connect: bool,
    /// Open a new tab in the existing window instead of a new OS window.
    pub in_tab: bool,
}

/// Computes the per-user Unix domain socket path corresponding to `profiles_path`.
///
/// Different `--profiles <file>` catalogs get distinct socket names (via a deterministic FNV-1a
/// tag) so independent team/test catalogs do not cross-talk. Keeps the resulting path short to
/// stay well within macOS's 104-byte `sun_path` limit.
#[must_use]
pub fn socket_path_for_profiles(
    config_dir: Option<&Path>,
    profiles_path: Option<&Path>,
) -> PathBuf {
    let file_name = match profiles_path {
        Some(path) => format!(
            "ipc-{:016x}.sock",
            fnv1a_64(path.as_os_str().as_encoded_bytes())
        ),
        None => "ipc.sock".to_owned(),
    };
    if let Some(dir) = config_dir {
        let candidate = dir.join(&file_name);
        // macOS sockaddr_un.sun_path holds at most 104 bytes including NUL.
        if candidate.as_os_str().len() <= 96 {
            return candidate;
        }
    }
    std::env::temp_dir().join(format!("bastion3270-{file_name}"))
}

/// Deterministic 64-bit FNV-1a hash (non-cryptographic; only used to distinguish socket filenames).
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(unix)]
mod unix_impl {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use super::{OpenRequest, MAX_REQUEST_BYTES};

    const IO_TIMEOUT: Duration = Duration::from_secs(2);
    const CHANNEL_CAPACITY: usize = 16;

    /// Attempts to forward `request` to an already-running instance listening at `socket_path`.
    ///
    /// Returns `true` only when the running instance acknowledged receipt of the request.
    pub fn try_send_to_running(socket_path: &Path, request: &OpenRequest) -> bool {
        let Ok(payload) = toml::to_string(request) else {
            return false;
        };
        if payload.len() > MAX_REQUEST_BYTES {
            return false;
        }
        let Ok(mut stream) = UnixStream::connect(socket_path) else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        if stream.write_all(payload.as_bytes()).is_err() {
            return false;
        }
        let _ = stream.flush();
        if stream.shutdown(Shutdown::Write).is_err() {
            return false;
        }
        let mut ack = [0u8; 8];
        matches!(stream.read(&mut ack), Ok(n) if ack.get(..n).is_some_and(|b| b.starts_with(b"ok")))
    }

    /// Background Unix domain socket listener owned by the primary `bastion3270-gui` process.
    ///
    /// Dropping this handle stops the listener thread and removes the socket file.
    #[derive(Debug)]
    pub struct SingleInstanceServer {
        path: PathBuf,
        shutdown: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    impl SingleInstanceServer {
        /// Binds `socket_path` (recovering cleanly from a stale socket left by a crashed process)
        /// and spawns a lightweight listener thread delivering [`OpenRequest`]s over the returned
        /// bounded channel.
        ///
        /// # Errors
        /// Returns an [`io::Error`] if the socket directory cannot be created, another live
        /// instance already owns `socket_path`, or the listener thread cannot be spawned.
        pub fn bind(socket_path: PathBuf) -> io::Result<(Self, mpsc::Receiver<OpenRequest>)> {
            if let Some(parent) = socket_path.parent() {
                if !parent.exists() {
                    fs::create_dir_all(parent)?;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }

            let listener = match UnixListener::bind(&socket_path) {
                Ok(listener) => listener,
                Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
                    // Check whether an active process is listening; if not, clean up the stale
                    // socket file left by an earlier hard kill (`SIGKILL`).
                    match UnixStream::connect(&socket_path) {
                        Err(probe_err)
                            if matches!(
                                probe_err.kind(),
                                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                            ) =>
                        {
                            let _ = fs::remove_file(&socket_path);
                            UnixListener::bind(&socket_path)?
                        }
                        Ok(_) | Err(_) => return Err(err),
                    }
                }
                Err(err) => return Err(err),
            };

            let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
            listener.set_nonblocking(true)?;

            let (tx, rx) = mpsc::sync_channel::<OpenRequest>(CHANNEL_CAPACITY);
            let shutdown = Arc::new(AtomicBool::new(false));
            let thread_shutdown = Arc::clone(&shutdown);

            let worker = thread::Builder::new()
                .name("bastion3270-ipc".to_owned())
                .spawn(move || accept_loop(&listener, &tx, &thread_shutdown))?;

            Ok((
                Self {
                    path: socket_path,
                    shutdown,
                    worker: Some(worker),
                },
                rx,
            ))
        }
    }

    const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(50);

    fn accept_loop(
        listener: &UnixListener,
        tx: &mpsc::SyncSender<OpenRequest>,
        shutdown: &AtomicBool,
    ) {
        while !shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    handle_client(stream, tx);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(_) => break,
            }
        }
    }

    fn handle_client(mut stream: UnixStream, tx: &mpsc::SyncSender<OpenRequest>) {
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

        let mut buf = Vec::with_capacity(256);
        let max_read = (MAX_REQUEST_BYTES + 1) as u64;
        if Read::by_ref(&mut stream)
            .take(max_read)
            .read_to_end(&mut buf)
            .is_err()
        {
            return;
        }
        if buf.len() > MAX_REQUEST_BYTES {
            tracing::warn!(
                target: "bastion3270_gui::ipc",
                bytes = buf.len(),
                "ignoring oversized local IPC request"
            );
            return;
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            return;
        };
        let Ok(req) = toml::from_str::<OpenRequest>(text) else {
            tracing::warn!(target: "bastion3270_gui::ipc", "ignoring malformed local IPC request");
            return;
        };
        if tx.try_send(req).is_ok() {
            let _ = stream.write_all(b"ok\n");
            let _ = stream.flush();
        }
    }

    impl Drop for SingleInstanceServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(not(unix))]
mod non_unix_impl {
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;

    use super::OpenRequest;

    /// Always returns `false` on platforms without Unix domain socket IPC.
    #[must_use]
    pub const fn try_send_to_running(_socket_path: &Path, _request: &OpenRequest) -> bool {
        false
    }

    /// No-op single-instance server handle on platforms without Unix domain socket IPC.
    #[derive(Debug)]
    pub struct SingleInstanceServer;

    impl SingleInstanceServer {
        /// Returns a disconnected channel without listening on non-Unix platforms.
        ///
        /// # Errors
        /// Never returns an error.
        pub fn bind(_socket_path: PathBuf) -> io::Result<(Self, mpsc::Receiver<OpenRequest>)> {
            let (_tx, rx) = mpsc::channel();
            Ok((Self, rx))
        }
    }
}

#[cfg(not(unix))]
pub use non_unix_impl::{try_send_to_running, SingleInstanceServer};
#[cfg(unix)]
pub use unix_impl::{try_send_to_running, SingleInstanceServer};

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::io::Write;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::*;

    fn temp_sock(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("b3270-test-{tag}-{nanos}.sock"))
    }

    #[test]
    fn send_and_receive_open_request_over_unix_socket() {
        let sock = temp_sock("roundtrip");
        let (server, rx) = SingleInstanceServer::bind(sock.clone()).expect("bind ipc");

        let req = OpenRequest {
            profile: Some("KB1A".to_owned()),
            connect: true,
            in_tab: false,
        };
        assert!(try_send_to_running(&sock, &req));
        let received = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("receive request");
        assert_eq!(received, req);

        drop(server);
        assert!(!sock.exists(), "socket file must be removed on drop");
    }

    #[test]
    fn bind_recovers_from_stale_socket_and_rejects_oversized_payload() {
        let sock = temp_sock("stale");
        // Create a stale socket left behind after a listener drops without unlinking.
        {
            let _stale = UnixListener::bind(&sock).expect("bind stale");
        }
        assert!(sock.exists());

        let (_server, rx) = SingleInstanceServer::bind(sock.clone()).expect("recover stale socket");

        // Oversized payload must be ignored without breaking the listener.
        let mut raw = UnixStream::connect(&sock).expect("connect raw");
        let _ = raw.write_all(&vec![b'x'; MAX_REQUEST_BYTES + 64]);
        let _ = raw.shutdown(std::net::Shutdown::Write);
        drop(raw);

        // Subsequent valid request still arrives cleanly.
        let valid = OpenRequest {
            profile: Some("KB0A".to_owned()),
            connect: true,
            in_tab: true,
        };
        assert!(try_send_to_running(&sock, &valid));
        let received = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("receive valid request");
        assert_eq!(received, valid);
    }

    #[test]
    fn socket_path_distinguishes_different_profile_files() {
        let dir = Path::new("/tmp/b3270");
        let a = socket_path_for_profiles(Some(dir), Some(Path::new("/a/profiles.toml")));
        let b = socket_path_for_profiles(Some(dir), Some(Path::new("/b/profiles.toml")));
        assert_ne!(a, b);
    }
}
