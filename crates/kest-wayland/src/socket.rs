//! Non-blocking Linux Unix-domain socket Wayland server & test client wrapper.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use kest_proto::{Error, Result};

use crate::ffi::{lstat_dev_ino, recv_msg_with_fds, send_msg_with_fds};
use crate::seat::ClientId;
use crate::server::{ServerEvent, WaylandServer};
use crate::wire::WireFd;

const RECV_BUF_BYTES: usize = 16_384;
/// Fair per-poll dispatch budget per client.
pub const MAX_FRAMES_PER_POLL: usize = 64;
/// Maximum queued outgoing bytes per socket client before disconnecting.
pub const MAX_OUTGOING_BYTES: usize = 1024 * 1024;
/// Maximum queued outgoing file descriptors per socket client before disconnecting.
pub const MAX_OUTGOING_FDS: usize = 64;

#[derive(Debug)]
struct TxItem {
    bytes: Vec<u8>,
    offset: usize,
    fds: Vec<OwnedFd>,
}

#[derive(Debug)]
struct SocketClient {
    stream: UnixStream,
    tx_queue: VecDeque<TxItem>,
    tx_bytes_queued: usize,
    tx_fds_queued: usize,
}

impl SocketClient {
    fn enqueue(&mut self, bytes: Vec<u8>, fds: Vec<OwnedFd>) -> Result<()> {
        if bytes.is_empty() && fds.is_empty() {
            return Ok(());
        }
        let next_bytes = self.tx_bytes_queued.saturating_add(bytes.len());
        let next_fds = self.tx_fds_queued.saturating_add(fds.len());
        if next_bytes > MAX_OUTGOING_BYTES || next_fds > MAX_OUTGOING_FDS {
            return Err(Error::BrokenPipe);
        }
        self.tx_bytes_queued = next_bytes;
        self.tx_fds_queued = next_fds;
        self.tx_queue.push_back(TxItem {
            bytes,
            offset: 0,
            fds,
        });
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        let fd = self.stream.as_raw_fd();
        while let Some(front) = self.tx_queue.front_mut() {
            let rem = &front.bytes[front.offset..];
            let raw_fds: Vec<RawFd> = front.fds.iter().map(AsRawFd::as_raw_fd).collect();
            match send_msg_with_fds(fd, rem, &raw_fds) {
                Ok(0) => return Err(Error::BrokenPipe),
                Ok(n) => {
                    front.offset += n;
                    self.tx_bytes_queued = self.tx_bytes_queued.saturating_sub(n);
                    // Ancillary fds are delivered on the first successful sendmsg of this message.
                    if !front.fds.is_empty() {
                        self.tx_fds_queued = self.tx_fds_queued.saturating_sub(front.fds.len());
                        front.fds.clear();
                    }
                    if front.offset >= front.bytes.len() {
                        self.tx_queue.pop_front();
                    }
                }
                Err(Error::WouldBlock) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// Real Linux Unix-domain socket listener driving [`WaylandServer`].
#[derive(Debug)]
pub struct WaylandSocketServer {
    socket_path: PathBuf,
    sock_dev_ino: (u64, u64),
    listener: UnixListener,
    server: WaylandServer,
    clients: BTreeMap<ClientId, SocketClient>,
}

impl WaylandSocketServer {
    /// Bind a new non-blocking Unix domain socket at `socket_path` and record its `(dev, ino)`.
    pub fn bind(socket_path: impl AsRef<Path>) -> Result<Self> {
        let path = socket_path.as_ref().to_path_buf();
        let listener = UnixListener::bind(&path).map_err(map_io_err)?;
        listener.set_nonblocking(true).map_err(map_io_err)?;
        let sock_dev_ino = lstat_dev_ino(&path)?;
        Ok(Self {
            socket_path: path,
            sock_dev_ino,
            listener,
            server: WaylandServer::new(),
            clients: BTreeMap::new(),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
    pub fn server(&self) -> &WaylandServer {
        &self.server
    }
    pub fn server_mut(&mut self) -> &mut WaylandServer {
        &mut self.server
    }

    /// Non-blockingly accept all queued client connections.
    pub fn accept_pending(&mut self) -> Result<Vec<ClientId>> {
        let mut accepted = Vec::new();
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true).map_err(map_io_err)?;
                    let id = self.server.connect_client();
                    self.clients.insert(
                        id,
                        SocketClient {
                            stream,
                            tx_queue: VecDeque::new(),
                            tx_bytes_queued: 0,
                            tx_fds_queued: 0,
                        },
                    );
                    accepted.push(id);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(map_io_err(e)),
            }
        }
        Ok(accepted)
    }

    /// Accept clients, read wire messages + `SCM_RIGHTS` fds, dispatch, and flush replies,
    /// leaving queued [`ServerEvent`]s in [`Self::server_mut`] for compositor consumption.
    pub fn poll_io(&mut self) -> Result<()> {
        let _ = self.accept_pending()?;
        let client_ids: Vec<ClientId> = self.clients.keys().copied().collect();
        let mut disconnected = Vec::new();
        let mut buf = [0u8; RECV_BUF_BYTES];

        for cid in client_ids {
            let mut frames_left = MAX_FRAMES_PER_POLL;
            let mut ok = match self
                .server
                .feed_bytes_budgeted(cid, &[], Vec::new(), frames_left)
            {
                Ok(done) => {
                    frames_left = frames_left.saturating_sub(done);
                    !self.server.is_client_dead(cid)
                }
                Err(_) => false,
            };
            while ok
                && frames_left > 0
                && let Some(c) = self.clients.get(&cid)
            {
                match recv_msg_with_fds(c.stream.as_raw_fd(), &mut buf) {
                    Ok((0, _)) => ok = false,
                    Ok((n, fds)) => {
                        let wfds = fds.into_iter().map(WireFd::Os).collect();
                        match self
                            .server
                            .feed_bytes_budgeted(cid, &buf[..n], wfds, frames_left)
                        {
                            Ok(done) => {
                                frames_left = frames_left.saturating_sub(done);
                                ok = !self.server.is_client_dead(cid);
                            }
                            Err(_) => ok = false,
                        }
                    }
                    Err(Error::WouldBlock) => break,
                    Err(_) => ok = false,
                }
            }
            if !ok {
                let _ = self.flush_client(cid);
                disconnected.push(cid);
            }
        }

        let live_ids: Vec<ClientId> = self.clients.keys().copied().collect();
        for cid in live_ids {
            if disconnected.contains(&cid) {
                continue;
            }
            let dead = self.server.is_client_dead(cid);
            if self.flush_client(cid).is_err() || dead {
                disconnected.push(cid);
            }
        }

        for cid in disconnected {
            self.clients.remove(&cid);
            self.server.disconnect_client(cid);
        }

        Ok(())
    }

    /// Accept clients, read wire messages + `SCM_RIGHTS` fds (within per-poll budget),
    /// dispatch, flush replies, disconnect errored/closed clients, and drain [`ServerEvent`]s.
    pub fn poll_once(&mut self) -> Result<Vec<ServerEvent>> {
        self.poll_io()?;
        Ok(self.server.drain_events())
    }

    /// Flush all queued outgoing wire messages and fds for every connected client.
    /// Disconnects any peer that fails to flush and returns the first flush error.
    pub fn flush_all(&mut self) -> Result<()> {
        let ids: Vec<ClientId> = self.clients.keys().copied().collect();
        let mut dead = Vec::new();
        let mut first_err = None;
        for cid in ids {
            if let Err(e) = self.flush_client(cid) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
                dead.push(cid);
            }
        }
        for cid in dead {
            self.clients.remove(&cid);
            self.server.disconnect_client(cid);
        }
        first_err.map_or(Ok(()), Err)
    }

    fn flush_client(&mut self, cid: ClientId) -> Result<()> {
        let msgs = self.server.take_outgoing_messages(cid);
        let Some(client) = self.clients.get_mut(&cid) else {
            return Ok(());
        };
        for m in msgs {
            let os_fds: Vec<OwnedFd> = m
                .fds
                .into_iter()
                .filter_map(|f| match f {
                    WireFd::Os(fd) => Some(fd),
                    WireFd::Sim(_) => None,
                })
                .collect();
            client.enqueue(m.bytes, os_fds)?;
        }
        client.flush()
    }
}

impl Drop for WaylandSocketServer {
    fn drop(&mut self) {
        // Ownership-aware unlink: only remove if path still points to our exact bound socket inode.
        if lstat_dev_ino(&self.socket_path).ok() == Some(self.sock_dev_ino) {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

/// Non-blocking Unix-socket Wayland client helper for integration tests and tooling.
#[derive(Debug)]
pub struct WaylandClientConn {
    stream: UnixStream,
}

impl WaylandClientConn {
    pub fn connect(socket_path: impl AsRef<Path>) -> Result<Self> {
        let stream = UnixStream::connect(socket_path).map_err(map_io_err)?;
        stream.set_nonblocking(true).map_err(map_io_err)?;
        Ok(Self { stream })
    }

    pub fn send(&self, data: &[u8], fds: &[RawFd]) -> Result<usize> {
        send_msg_with_fds(self.stream.as_raw_fd(), data, fds)
    }

    pub fn recv(&self, buf: &mut [u8]) -> Result<(usize, Vec<OwnedFd>)> {
        recv_msg_with_fds(self.stream.as_raw_fd(), buf)
    }
}

fn map_io_err(e: io::Error) -> Error {
    use io::ErrorKind as K;
    match e.kind() {
        K::NotFound => Error::NotFound,
        K::PermissionDenied => Error::PermissionDenied,
        K::AlreadyExists => Error::AlreadyExists,
        K::InvalidInput => Error::InvalidInput,
        K::WouldBlock => Error::WouldBlock,
        K::BrokenPipe | K::ConnectionReset => Error::BrokenPipe,
        _ => Error::Io,
    }
}
