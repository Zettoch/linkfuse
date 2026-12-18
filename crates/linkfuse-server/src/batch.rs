//! The UDP socket of the server loops, in batches: many datagrams per system call. The upload
//! loop receives and sends; the download loop only sends (`BatchSocket::send_only`).
//!
//! Receiving: on Linux one `recvmmsg` call takes up to `BATCH` messages, and UDP GRO lets the
//! kernel hand over a run of datagrams from one sender as one message, which is split here at
//! its segment size. Sending: replies are queued, then `flush` sends them. A run of datagrams to
//! the same address with the same size goes out in one `sendmsg` call with UDP GSO (the last one
//! may be shorter). Other systems (the tests on Windows) get one datagram per call, as before.
//!
//! The batching uses `nix`, which wraps the system calls in safe functions; this crate has no
//! `unsafe` code. `nix` is already in the server's tree (the TUN crate uses it). The socket
//! keeps the kernel's default path MTU handling: a datagram bigger than a smaller path MTU is
//! still fragmented, as before.
//!
//! The I/O is behind the small `DatagramIo` trait, so tests can give a socket that fails a
//! send in the middle of a batch.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tracing::{debug, warn};

/// The most datagrams `recv_batch` gives out per call, and the most messages one receive
/// system call takes. The loop also takes at most this many device packets per wake.
pub(crate) const BATCH: usize = 64;

/// One message slot of the receive buffer. It holds any UDP datagram, so a big one is never
/// cut (Windows reports an error instead), and any GRO run the kernel makes (at most 64 KiB).
const SLOT: usize = 65536;

/// The most datagrams in one GSO send. Linux refuses more (UDP_MAX_SEGMENTS).
const GSO_MAX_SEGMENTS: usize = 64;

/// The most bytes in one GSO send: the biggest IPv4 UDP payload (65,535 - 20 - 8).
const GSO_MAX_BYTES: usize = 65_507;

/// What the server asks for each buffer of its socket: 4 MiB. Linux's default (about 208 KiB)
/// dropped about 3 % of a fast upload's datagrams before the loop could read them. The kernel
/// gives at most `net.core.rmem_max` and `wmem_max`; the install script raises them to this.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// One of the socket's two buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum Buffer {
    Receive,
    Send,
}

/// Asks for `SOCKET_BUFFER` for each buffer with `set`, then reads back with `get` what the
/// kernel gave, in the same terms. Says so in the log when that is less. Returns the sizes,
/// receive then send; `None` where `get` failed. A failure never stops the server: the socket
/// works with smaller buffers, as before.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn size_buffers(
    mut set: impl FnMut(Buffer, usize) -> io::Result<()>,
    mut get: impl FnMut(Buffer) -> io::Result<usize>,
) -> [Option<usize>; 2] {
    [Buffer::Receive, Buffer::Send].map(|which| {
        if let Err(e) = set(which, SOCKET_BUFFER) {
            warn!(error = %e, ?which, "could not size the socket's buffer");
        }
        match get(which) {
            Ok(size) => {
                if size < SOCKET_BUFFER {
                    let sysctl = match which {
                        Buffer::Receive => "net.core.rmem_max",
                        Buffer::Send => "net.core.wmem_max",
                    };
                    warn!(
                        ?which,
                        bytes = size,
                        wanted = SOCKET_BUFFER,
                        "the socket's buffer is smaller than asked for: {sysctl} is lower \
                         (the install script raises it)"
                    );
                } else {
                    debug!(?which, bytes = size, "the socket's buffer");
                }
                Some(size)
            }
            Err(e) => {
                debug!(error = %e, ?which, "could not read the socket's buffer size");
                None
            }
        }
    })
}

/// What one receive gave for one message slot.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Received {
    pub(crate) from: SocketAddr,
    /// The bytes in the slot.
    pub(crate) len: usize,
    /// The size of each datagram in the slot (a GRO run; the last may be shorter). 0 or `len`
    /// for one datagram.
    pub(crate) stride: usize,
}

impl Default for Received {
    fn default() -> Received {
        Received {
            from: SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            len: 0,
            stride: 0,
        }
    }
}

/// The socket calls `BatchSocket` needs. `UdpIo` is the real one.
///
/// Implementations may write `async fn` for `readable` and `writable`. The futures must be
/// `Send`.
pub(crate) trait DatagramIo: Send + Sync {
    /// Waits until a receive may find something.
    fn readable(&self) -> impl Future<Output = io::Result<()>> + Send;
    /// Waits until a send may go through.
    fn writable(&self) -> impl Future<Output = io::Result<()>> + Send;
    /// Receives without waiting, up to `meta.len()` messages: message `i` into the `SLOT` bytes
    /// of `buf` from `i * SLOT`, its details into `meta[i]`. Returns how many came, or
    /// `WouldBlock` when none was waiting.
    fn try_recv(&self, buf: &mut [u8], meta: &mut [Received]) -> io::Result<usize>;
    /// Sends one message without waiting. With `segment`, `data` is a run of datagrams of that
    /// size (the last may be shorter), sent with UDP GSO. `WouldBlock` when the socket is full.
    fn try_send(&self, to: SocketAddr, data: &[u8], segment: Option<u16>) -> io::Result<()>;
    /// The most datagrams in one GSO send; 1 without GSO.
    fn max_segments(&self) -> usize;
}

/// One datagram waiting in the send buffer.
#[derive(Debug, Clone, Copy)]
struct Queued {
    to: SocketAddr,
    start: usize,
    len: usize,
}

/// The server's UDP socket with batched receive and send. Its memory is fixed: `BATCH` slots
/// of 64 KiB for receiving, and at most `BATCH` queued datagrams.
pub(crate) struct BatchSocket<I> {
    io: I,
    recv_buf: Vec<u8>,
    recv_meta: Vec<Received>,
    /// How many slots the last receive filled.
    filled: usize,
    /// The first slot not fully given out yet, and how far into it.
    next: usize,
    offset: usize,
    send_buf: Vec<u8>,
    queued: Vec<Queued>,
    /// False once the system refused GSO for good.
    gso: bool,
    /// The last GSO send refused as too big for its path (see `TooBig`).
    too_big: Option<TooBig>,
}

/// A GSO send that Linux refused with EINVAL: its segments do not fit the path MTU to that
/// address (a path with a smaller MTU, such as some mobile networks). Then each flush would try
/// GSO, fail and send one by one. So runs to that address with segments of this size or more go
/// one by one at once; smaller ones still use GSO. After `GSO_RETRY_AFTER` datagrams sent one
/// by one like that, GSO is tried again, as the path may have changed.
#[derive(Debug, Clone, Copy)]
struct TooBig {
    to: SocketAddr,
    segment: usize,
    /// Datagrams sent one by one since.
    skipped: u32,
}

/// How many datagrams go one by one after a `TooBig` refusal before GSO is tried again. A new
/// try costs one failed system call, so this is about one in 4,096 sends at most.
const GSO_RETRY_AFTER: u32 = 4096;

impl<I: DatagramIo> BatchSocket<I> {
    pub(crate) fn new(io: I) -> BatchSocket<I> {
        BatchSocket {
            io,
            recv_buf: vec![0; BATCH * SLOT],
            recv_meta: vec![Received::default(); BATCH],
            filled: 0,
            next: 0,
            offset: 0,
            send_buf: Vec::new(),
            queued: Vec::with_capacity(BATCH),
            gso: true,
            too_big: None,
        }
    }

    /// A socket that only sends: the download loop's. It has no receive buffers, so
    /// `recv_batch` refuses.
    pub(crate) fn send_only(io: I) -> BatchSocket<I> {
        BatchSocket {
            io,
            recv_buf: Vec::new(),
            recv_meta: Vec::new(),
            filled: 0,
            next: 0,
            offset: 0,
            send_buf: Vec::new(),
            queued: Vec::with_capacity(BATCH),
            gso: true,
            too_big: None,
        }
    }

    /// Receives the next datagrams: at most `BATCH`, each as its source and its bytes in the
    /// receive buffer (see `received`). Waits when there are none. A GRO run longer than what
    /// is left of the batch is given out over several calls. Cancel-safe: nothing changes
    /// before the receive returned.
    pub(crate) async fn recv_batch(
        &mut self,
        out: &mut Vec<(SocketAddr, Range<usize>)>,
    ) -> io::Result<()> {
        out.clear();
        if self.recv_meta.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this socket only sends",
            ));
        }
        if self.next >= self.filled {
            loop {
                self.io.readable().await?;
                match self.io.try_recv(&mut self.recv_buf, &mut self.recv_meta) {
                    // Nothing came: wait again. `UdpIo` reports 0 messages as `WouldBlock`, so
                    // tokio clears the readiness and the wait does not end at once.
                    Ok(0) => continue,
                    Ok(n) => {
                        self.filled = n.min(self.recv_meta.len());
                        self.next = 0;
                        self.offset = 0;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        while out.len() < BATCH && self.next < self.filled {
            let meta = self.recv_meta[self.next];
            let base = self.next * SLOT;
            let len = meta.len.min(SLOT);
            let stride = if meta.stride == 0 || meta.stride > len {
                len
            } else {
                meta.stride
            };
            let end = (self.offset + stride).min(len);
            out.push((meta.from, base + self.offset..base + end));
            self.offset = end;
            if self.offset >= len {
                self.next += 1;
                self.offset = 0;
            }
        }
        Ok(())
    }

    /// The bytes of a datagram that `recv_batch` gave out. Valid until the next `recv_batch`.
    pub(crate) fn received(&self, range: Range<usize>) -> &[u8] {
        self.recv_buf.get(range).unwrap_or_default()
    }

    /// Queues a datagram for the next `flush`. The loop flushes after at most `BATCH`
    /// datagrams; one more than that is dropped, so the queue can't grow.
    pub(crate) fn queue(&mut self, to: SocketAddr, datagram: &[u8]) {
        if self.queued.len() >= BATCH {
            debug!("dropped a datagram: the send queue is full");
            return;
        }
        self.queued.push(Queued {
            to,
            start: self.send_buf.len(),
            len: datagram.len(),
        });
        self.send_buf.extend_from_slice(datagram);
    }

    /// Drops everything queued, unsent.
    pub(crate) fn discard_queued(&mut self) {
        self.queued.clear();
        self.send_buf.clear();
    }

    /// Sends everything queued: each run of the same address and size in one GSO call, the
    /// rest one by one. Waits while the socket is full. A datagram whose send fails is logged
    /// at debug level and dropped; the others still go, each once. When a GSO send fails, its
    /// datagrams go one by one (nothing of a failed call was sent).
    pub(crate) async fn flush(&mut self) {
        let mut i = 0;
        while i < self.queued.len() {
            let end = self.run_end(i);
            let first = self.queued[i];
            if end - i > 1 {
                let last = self.queued[end - 1];
                let bytes = first.start..last.start + last.len;
                // `run_end` only makes runs of datagrams that fit a u16.
                let segment = u16::try_from(first.len).ok();
                if let Err(e) = self.send(first.to, bytes, segment).await {
                    let datagrams = end - i;
                    debug!(error = %e, datagrams, "a GSO send failed; sending one by one");
                    if refuses_gso(&e) {
                        self.gso = false;
                    } else if is_too_big(&e) {
                        self.remember_too_big(first.to, first.len);
                    }
                    for k in i..end {
                        self.send_one(k).await;
                    }
                }
            } else {
                self.send_one(i).await;
            }
            i = end;
        }
        self.queued.clear();
        self.send_buf.clear();
    }

    /// Remembers that a GSO send of `segment`-byte datagrams to `to` was too big for its path.
    /// A smaller size refused for the same address lowers the size.
    fn remember_too_big(&mut self, to: SocketAddr, segment: usize) {
        let segment = match self.too_big {
            Some(old) if old.to == to => old.segment.min(segment),
            _ => segment,
        };
        self.too_big = Some(TooBig {
            to,
            segment,
            skipped: 0,
        });
    }

    /// True when the datagram goes alone because GSO was refused as too big for its address
    /// and size. Counts it, and forgets the refusal after `GSO_RETRY_AFTER` of them.
    fn held_back_by_too_big(&mut self, q: Queued) -> bool {
        let Some(too_big) = self.too_big.as_mut() else {
            return false;
        };
        if too_big.to != q.to || q.len < too_big.segment {
            return false;
        }
        too_big.skipped += 1;
        if too_big.skipped > GSO_RETRY_AFTER {
            self.too_big = None;
            return false;
        }
        true
    }

    /// The end of the run of datagrams that starts at `i` and can go in one GSO send: the same
    /// address, the size of the first (the last may be shorter), within the GSO limits.
    fn run_end(&mut self, i: usize) -> usize {
        let first = self.queued[i];
        let max = if self.gso && !self.held_back_by_too_big(first) {
            self.io.max_segments().min(GSO_MAX_SEGMENTS)
        } else {
            1
        };
        if max < 2 || first.len == 0 || first.len > usize::from(u16::MAX) {
            return i + 1;
        }
        let mut end = i + 1;
        let mut bytes = first.len;
        while let Some(next) = self.queued.get(end) {
            if end - i >= max
                || next.to != first.to
                || next.len == 0
                || next.len > first.len
                || bytes + next.len > GSO_MAX_BYTES
            {
                break;
            }
            bytes += next.len;
            end += 1;
            if next.len < first.len {
                break;
            }
        }
        end
    }

    /// Sends queued datagram `k` alone. A failure is logged and the datagram dropped.
    async fn send_one(&self, k: usize) {
        let q = self.queued[k];
        if let Err(e) = self.send(q.to, q.start..q.start + q.len, None).await {
            debug!(error = %e, "UDP send failed");
        }
    }

    /// Sends one message, waiting while the socket is full.
    async fn send(
        &self,
        to: SocketAddr,
        bytes: Range<usize>,
        segment: Option<u16>,
    ) -> io::Result<()> {
        let data = self.send_buf.get(bytes).unwrap_or_default();
        loop {
            match self.io.try_send(to, data, segment) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.io.writable().await?,
                other => return other,
            }
        }
    }
}

/// True for the error Linux gives when a GSO send's segments do not fit the path MTU (EINVAL,
/// which Rust reports as `InvalidInput`; the tests' fake socket uses the kind alone).
fn is_too_big(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::InvalidInput
}

/// True for the error Linux gives when the network device can't do GSO at all (EIO). Then
/// GSO stays off. Other GSO errors (such as a smaller path MTU, `is_too_big`) only split that
/// send, and runs like it.
fn refuses_gso(e: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        e.raw_os_error() == Some(libc::EIO)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = e;
        false
    }
}

/// The real UDP socket.
pub(crate) struct UdpIo {
    socket: Arc<UdpSocket>,
    max_segments: usize,
}

impl UdpIo {
    /// On Linux this turns on UDP GRO and checks for GSO. Neither is needed: without them the
    /// socket works one datagram at a time.
    pub(crate) fn new(socket: UdpSocket) -> UdpIo {
        #[cfg(target_os = "linux")]
        let max_segments = linux::setup(&socket);
        #[cfg(not(target_os = "linux"))]
        let max_segments = 1;
        UdpIo {
            socket: Arc::new(socket),
            max_segments,
        }
    }

    /// The same socket, for the other loop on the same runtime.
    pub(crate) fn shared(&self) -> UdpIo {
        UdpIo {
            socket: Arc::clone(&self.socket),
            max_segments: self.max_segments,
        }
    }
}

impl DatagramIo for UdpIo {
    async fn readable(&self) -> io::Result<()> {
        self.socket.readable().await
    }

    async fn writable(&self) -> io::Result<()> {
        self.socket.writable().await
    }

    fn try_recv(&self, buf: &mut [u8], meta: &mut [Received]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            // tokio clears the readiness only on `WouldBlock`; a receive of 0 messages must
            // clear it too, or the next wait for readable would end at once, again and again.
            self.socket.try_io(tokio::io::Interest::READABLE, || {
                match linux::recv(&self.socket, buf, meta) {
                    Ok(0) => Err(io::ErrorKind::WouldBlock.into()),
                    other => other,
                }
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            // One datagram per call, as many as are waiting.
            let mut n = 0;
            for (slot, m) in buf.chunks_mut(SLOT).zip(meta.iter_mut()) {
                match self.socket.try_recv_from(slot) {
                    Ok((len, from)) => {
                        *m = Received {
                            from,
                            len,
                            stride: len,
                        };
                        n += 1;
                    }
                    Err(e) if n == 0 => return Err(e),
                    // The error comes again on the next call if it lasts.
                    Err(_) => break,
                }
            }
            Ok(n)
        }
    }

    fn try_send(&self, to: SocketAddr, data: &[u8], segment: Option<u16>) -> io::Result<()> {
        match segment {
            None => self.socket.try_send_to(data, to).map(|_| ()),
            #[cfg(target_os = "linux")]
            Some(size) => self.socket.try_io(tokio::io::Interest::WRITABLE, || {
                try_send_gso(&self.socket, to, data, size)
            }),
            // `max_segments` is 1 here, so this never comes. If it did, the flush would send
            // the datagrams one by one.
            #[cfg(not(target_os = "linux"))]
            Some(_) => Err(io::Error::new(io::ErrorKind::Unsupported, "no UDP GSO here")),
        }
    }

    fn max_segments(&self) -> usize {
        self.max_segments
    }
}

/// Sends `data` as a run of datagrams of `segment` bytes (the last may be shorter) in one call,
/// with UDP GSO.
#[cfg(target_os = "linux")]
pub(crate) fn try_send_gso(
    socket: &UdpSocket,
    to: SocketAddr,
    data: &[u8],
    segment: u16,
) -> io::Result<()> {
    use std::io::IoSlice;
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{ControlMessage, MsgFlags, SockaddrStorage, sendmsg};

    let iov = [IoSlice::new(data)];
    let cmsgs = [ControlMessage::UdpGsoSegments(&segment)];
    let addr = SockaddrStorage::from(to);
    sendmsg(socket.as_raw_fd(), &iov, &cmsgs, MsgFlags::empty(), Some(&addr))?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) use linux::GRO_RUNS;

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{self, IoSliceMut};
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd;

    use nix::sys::socket::{
        ControlMessageOwned, MsgFlags, MultiHeaders, SockaddrStorage, getsockopt, recvmmsg,
        setsockopt, sockopt,
    };
    use tokio::net::UdpSocket;
    use tracing::debug;

    use super::{BATCH, Buffer, GSO_MAX_SEGMENTS, Received, SLOT};

    /// How many receives so far gave a GRO run of more than one datagram, in all sockets. Tests
    /// read it to see that the kernel really joined datagrams.
    #[cfg(test)]
    pub(crate) static GRO_RUNS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// Sizes the buffers (`size_buffers`), turns on GRO and returns the most datagrams per GSO
    /// send (1 without GSO).
    pub(super) fn setup(socket: &UdpSocket) -> usize {
        super::size_buffers(
            |which, size| {
                match which {
                    Buffer::Receive => setsockopt(socket, sockopt::RcvBuf, &size),
                    Buffer::Send => setsockopt(socket, sockopt::SndBuf, &size),
                }
                .map_err(io::Error::from)
            },
            |which| {
                let got = match which {
                    Buffer::Receive => getsockopt(socket, sockopt::RcvBuf),
                    Buffer::Send => getsockopt(socket, sockopt::SndBuf),
                };
                // Linux reports twice the size it was asked for: the rest is its bookkeeping.
                got.map(|bytes| bytes / 2).map_err(io::Error::from)
            },
        );
        if let Err(e) = setsockopt(socket, sockopt::UdpGroSegment, &true) {
            debug!(error = %e, "UDP GRO is not available");
        }
        match getsockopt(socket, sockopt::UdpGsoSegment) {
            Ok(_) => GSO_MAX_SEGMENTS,
            Err(e) => {
                debug!(error = %e, "UDP GSO is not available");
                1
            }
        }
    }

    /// One `recvmmsg` call. The headers are made for each call: the kernel changes their
    /// control-data length on every receive, and `nix` does not set it back.
    pub(super) fn recv(
        socket: &UdpSocket,
        buf: &mut [u8],
        meta: &mut [Received],
    ) -> io::Result<usize> {
        let count = meta.len().min(BATCH);
        let mut headers =
            MultiHeaders::<SockaddrStorage>::preallocate(count, Some(nix::cmsg_space!(i32)));
        let mut chunks = buf.chunks_mut(SLOT);
        let mut slices: [[IoSliceMut<'_>; 1]; BATCH] =
            std::array::from_fn(|_| [IoSliceMut::new(chunks.next().unwrap_or_default())]);
        let results = recvmmsg(
            socket.as_raw_fd(),
            &mut headers,
            slices.iter_mut().take(count),
            MsgFlags::empty(),
            None,
        )?;
        let mut n = 0;
        for (msg, m) in results.zip(meta.iter_mut()) {
            let mut stride = 0;
            match msg.cmsgs() {
                Ok(cmsgs) => {
                    for cmsg in cmsgs {
                        if let ControlMessageOwned::UdpGroSegments(size) = cmsg {
                            stride = usize::try_from(size).unwrap_or(0);
                        }
                    }
                }
                Err(e) => debug!(error = %e, "the control data of a receive was cut"),
            }
            let mut len = msg.bytes;
            if msg.flags.contains(MsgFlags::MSG_TRUNC) && stride > 0 {
                // A GRO run longer than the slot: keep its whole datagrams only.
                debug!("a GRO run was longer than the receive slot; its tail is dropped");
                len -= len % stride;
            }
            #[cfg(test)]
            if stride > 0 && len > stride {
                GRO_RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            // A UDP receive always has an address. Without one, the datagram comes from the
            // unspecified address and the header check drops it.
            *m = Received {
                from: msg
                    .address
                    .as_ref()
                    .and_then(std_addr)
                    .unwrap_or(Received::default().from),
                len,
                stride,
            };
            n += 1;
        }
        Ok(n)
    }

    fn std_addr(addr: &SockaddrStorage) -> Option<SocketAddr> {
        if let Some(v4) = addr.as_sockaddr_in() {
            return Some(SocketAddr::V4((*v4).into()));
        }
        addr.as_sockaddr_in6().map(|v6| SocketAddr::V6((*v6).into()))
    }
}

#[cfg(test)]
pub(crate) mod fake {
    //! A socket in memory for tests: datagrams come from a queue, sends are recorded, and a
    //! script can make send attempts fail.

    use std::collections::VecDeque;
    use std::io;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    use tokio::sync::Notify;

    use super::{DatagramIo, Received, SLOT};

    /// One received message: a datagram, or a GRO run with `stride`.
    #[derive(Debug, Clone)]
    pub(crate) struct FakeMsg {
        pub(crate) from: SocketAddr,
        pub(crate) data: Vec<u8>,
        pub(crate) stride: usize,
    }

    /// One send call that went through.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct FakeSend {
        pub(crate) to: SocketAddr,
        pub(crate) len: usize,
        pub(crate) segment: Option<u16>,
    }

    /// The test side and the shared state.
    #[derive(Debug, Default)]
    pub(crate) struct FakeNet {
        incoming: Mutex<VecDeque<FakeMsg>>,
        arrived: Notify,
        /// Give out at most one message per receive.
        pub(crate) one_per_recv: AtomicBool,
        /// The most messages each next receive gives out, one number per receive (see
        /// `limit_recvs`).
        recv_limits: Mutex<VecDeque<usize>>,
        /// How many messages each receive gave out.
        recv_calls: Mutex<Vec<usize>>,
        /// What the next send attempts do: `None` sends, `Some` fails with that error. When it
        /// is empty, all sends go through.
        script: Mutex<VecDeque<Option<io::Error>>>,
        /// Every datagram sent, a GSO send split at its segment size.
        sent: Mutex<Vec<(SocketAddr, Vec<u8>)>>,
        sends: Mutex<Vec<FakeSend>>,
        writable_waits: Mutex<usize>,
        /// While set, a wait for writable does not end (see `hold_writable`).
        writable_held: AtomicBool,
        writable_open: Notify,
        max_segments: usize,
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    impl FakeNet {
        pub(crate) fn new(max_segments: usize) -> Arc<FakeNet> {
            Arc::new(FakeNet {
                max_segments,
                ..FakeNet::default()
            })
        }

        /// Messages arrive, all at once.
        pub(crate) fn push(&self, msgs: impl IntoIterator<Item = FakeMsg>) {
            lock(&self.incoming).extend(msgs);
            self.arrived.notify_one();
        }

        /// One datagram arrives.
        pub(crate) fn push_one(&self, from: SocketAddr, data: &[u8]) {
            self.push([FakeMsg {
                from,
                data: data.to_vec(),
                stride: 0,
            }]);
        }

        /// The next receives give out at most these many messages, one number per receive.
        /// After the last one, a receive gives out as many as fit.
        pub(crate) fn limit_recvs(&self, limits: impl IntoIterator<Item = usize>) {
            lock(&self.recv_limits).extend(limits);
        }

        pub(crate) fn script(&self, outcomes: impl IntoIterator<Item = Option<io::Error>>) {
            lock(&self.script).extend(outcomes);
        }

        pub(crate) fn recv_calls(&self) -> Vec<usize> {
            lock(&self.recv_calls).clone()
        }

        pub(crate) fn sent(&self) -> Vec<(SocketAddr, Vec<u8>)> {
            lock(&self.sent).clone()
        }

        pub(crate) fn sends(&self) -> Vec<FakeSend> {
            lock(&self.sends).clone()
        }

        pub(crate) fn writable_waits(&self) -> usize {
            *lock(&self.writable_waits)
        }

        /// From now on, a wait for writable lasts until `release_writable`. With a scripted
        /// `WouldBlock`, this stops the loop in the middle of a flush.
        pub(crate) fn hold_writable(&self) {
            self.writable_held.store(true, Ordering::SeqCst);
        }

        pub(crate) fn release_writable(&self) {
            self.writable_held.store(false, Ordering::SeqCst);
            self.writable_open.notify_waiters();
        }

        /// Waits until at least `n` datagrams were sent, at most `wait`. Returns them all.
        pub(crate) async fn wait_sent(
            &self,
            n: usize,
            wait: Duration,
        ) -> Vec<(SocketAddr, Vec<u8>)> {
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                let sent = self.sent();
                if sent.len() >= n || tokio::time::Instant::now() >= deadline {
                    return sent;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    }

    /// The socket side, given to `BatchSocket`.
    pub(crate) struct FakeIo(pub(crate) Arc<FakeNet>);

    impl DatagramIo for FakeIo {
        async fn readable(&self) -> io::Result<()> {
            loop {
                if !lock(&self.0.incoming).is_empty() {
                    return Ok(());
                }
                self.0.arrived.notified().await;
            }
        }

        async fn writable(&self) -> io::Result<()> {
            *lock(&self.0.writable_waits) += 1;
            loop {
                // Made before the check, so a release in between is not missed.
                let open = self.0.writable_open.notified();
                if !self.0.writable_held.load(Ordering::SeqCst) {
                    return Ok(());
                }
                open.await;
            }
        }

        fn try_recv(&self, buf: &mut [u8], meta: &mut [Received]) -> io::Result<usize> {
            let mut incoming = lock(&self.0.incoming);
            let mut most = if self.0.one_per_recv.load(Ordering::SeqCst) {
                1
            } else {
                meta.len()
            };
            if !incoming.is_empty()
                && let Some(limit) = lock(&self.0.recv_limits).pop_front()
            {
                most = most.min(limit);
            }
            let mut n = 0;
            for (slot, m) in buf.chunks_mut(SLOT).zip(meta.iter_mut()).take(most) {
                let Some(msg) = incoming.pop_front() else {
                    break;
                };
                let len = msg.data.len().min(SLOT);
                slot[..len].copy_from_slice(&msg.data[..len]);
                *m = Received {
                    from: msg.from,
                    len,
                    stride: msg.stride,
                };
                n += 1;
            }
            if !incoming.is_empty() {
                // Like a socket that still has data: the next wait returns at once.
                self.0.arrived.notify_one();
            }
            drop(incoming);
            if n == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            lock(&self.0.recv_calls).push(n);
            Ok(n)
        }

        fn try_send(&self, to: SocketAddr, data: &[u8], segment: Option<u16>) -> io::Result<()> {
            if let Some(Some(e)) = lock(&self.0.script).pop_front() {
                return Err(e);
            }
            let size = segment.map_or(data.len(), usize::from).max(1);
            let mut sent = lock(&self.0.sent);
            if data.is_empty() {
                sent.push((to, Vec::new()));
            }
            for datagram in data.chunks(size) {
                sent.push((to, datagram.to_vec()));
            }
            lock(&self.0.sends).push(FakeSend {
                to,
                len: data.len(),
                segment,
            });
            Ok(())
        }

        fn max_segments(&self) -> usize {
            self.0.max_segments
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use super::fake::{FakeIo, FakeMsg, FakeNet, FakeSend};
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    fn socket(max_segments: usize) -> (BatchSocket<FakeIo>, Arc<FakeNet>) {
        let net = FakeNet::new(max_segments);
        (BatchSocket::new(FakeIo(net.clone())), net)
    }

    /// A datagram of `len` bytes that says which one it is.
    fn datagram(tag: u8, len: usize) -> Vec<u8> {
        vec![tag; len]
    }

    async fn batch(s: &mut BatchSocket<FakeIo>) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut out = Vec::new();
        s.recv_batch(&mut out).await.expect("receive");
        out.into_iter()
            .map(|(from, range)| (from, s.received(range).to_vec()))
            .collect()
    }

    /// Both buffers are asked for at `SOCKET_BUFFER`, and what the kernel gave is read back,
    /// also when it gave less or the request failed.
    #[test]
    fn socket_buffers_are_asked_for_and_read_back() {
        let mut asked = Vec::new();
        let sizes = size_buffers(
            |which, size| {
                asked.push((which, size));
                if which == Buffer::Send {
                    return Err(io::Error::other("refused"));
                }
                Ok(())
            },
            |which| match which {
                Buffer::Receive => Ok(SOCKET_BUFFER),
                Buffer::Send => Ok(212_992),
            },
        );
        assert_eq!(
            asked,
            [
                (Buffer::Receive, SOCKET_BUFFER),
                (Buffer::Send, SOCKET_BUFFER)
            ]
        );
        assert_eq!(sizes, [Some(SOCKET_BUFFER), Some(212_992)]);
        assert_eq!(SOCKET_BUFFER, 4 * 1024 * 1024);
        let unknown = size_buffers(|_, _| Ok(()), |_| Err(io::Error::other("no")));
        assert_eq!(unknown, [None, None]);
    }

    /// A real socket asks for bigger buffers and gets what the kernel allows: 4 MiB, or less
    /// where `net.core.rmem_max` and `wmem_max` are lower. Those two are not per network
    /// namespace: a container may not show them, and then only the request is seen.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_real_socket_asks_for_bigger_buffers() {
        use nix::sys::socket::{getsockopt, sockopt};

        let max = |name: &str| -> Option<usize> {
            let text = std::fs::read_to_string(format!("/proc/sys/net/core/{name}")).ok()?;
            text.trim().parse().ok()
        };
        let plain = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let default = getsockopt(&plain, sockopt::RcvBuf).expect("SO_RCVBUF");
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let io = UdpIo::new(socket);
        // Linux reports twice the size asked for (the rest is its own bookkeeping).
        let rcv = getsockopt(&*io.socket, sockopt::RcvBuf).expect("SO_RCVBUF");
        let snd = getsockopt(&*io.socket, sockopt::SndBuf).expect("SO_SNDBUF");
        match (max("rmem_max"), max("wmem_max")) {
            (Some(rmem), Some(wmem)) => {
                assert_eq!(rcv, 2 * SOCKET_BUFFER.min(rmem));
                assert_eq!(snd, 2 * SOCKET_BUFFER.min(wmem));
            }
            // A size was asked for: the default is not doubled, an asked-for size is.
            _ => assert_ne!(rcv, default, "the receive buffer was sized"),
        }
    }

    #[tokio::test]
    async fn gro_segments_are_split_at_the_segment_size() {
        let (mut s, net) = socket(1);
        let mut run = Vec::new();
        for tag in 1..=3 {
            run.extend(datagram(tag, 100));
        }
        run.extend(datagram(4, 40));
        net.push([
            FakeMsg {
                from: addr(1),
                data: run,
                stride: 100,
            },
            FakeMsg {
                from: addr(2),
                data: datagram(5, 70),
                stride: 0,
            },
        ]);
        let got = batch(&mut s).await;
        assert_eq!(
            got,
            vec![
                (addr(1), datagram(1, 100)),
                (addr(1), datagram(2, 100)),
                (addr(1), datagram(3, 100)),
                (addr(1), datagram(4, 40)),
                (addr(2), datagram(5, 70)),
            ]
        );
    }

    #[tokio::test]
    async fn a_batch_has_at_most_64_datagrams_and_the_rest_comes_next() {
        let (mut s, net) = socket(1);
        let run: Vec<u8> = (0..70u8).flat_map(|tag| datagram(tag, 10)).collect();
        net.push([FakeMsg {
            from: addr(1),
            data: run,
            stride: 10,
        }]);
        let first = batch(&mut s).await;
        assert_eq!(first.len(), BATCH);
        let second = batch(&mut s).await;
        assert_eq!(second.len(), 70 - BATCH);
        // All 70 in order, from one receive.
        let tags: Vec<u8> = first.iter().chain(&second).map(|(_, d)| d[0]).collect();
        assert_eq!(tags, (0..70).collect::<Vec<u8>>());
        assert!(first.iter().chain(&second).all(|(_, d)| d.len() == 10));
        assert_eq!(net.recv_calls(), vec![1]);
    }

    #[tokio::test]
    async fn an_empty_datagram_is_given_out_once() {
        let (mut s, net) = socket(1);
        net.push_one(addr(1), &[]);
        net.push_one(addr(2), &[7]);
        assert_eq!(
            batch(&mut s).await,
            vec![(addr(1), Vec::new()), (addr(2), vec![7])]
        );
    }

    #[tokio::test]
    async fn flush_with_nothing_queued_sends_nothing() {
        let (mut s, net) = socket(64);
        s.flush().await;
        assert!(net.sends().is_empty());
        assert_eq!(net.writable_waits(), 0);
        // Also after a flush that sent something.
        s.queue(addr(1), &datagram(1, 10));
        s.flush().await;
        s.flush().await;
        assert_eq!(net.sends().len(), 1);
    }

    #[tokio::test]
    async fn runs_of_the_same_address_and_size_go_in_one_gso_send() {
        let (mut s, net) = socket(64);
        for tag in 1..=5 {
            s.queue(addr(1), &datagram(tag, 100));
        }
        s.queue(addr(1), &datagram(6, 60));
        s.queue(addr(2), &datagram(7, 100));
        s.queue(addr(2), &datagram(8, 100));
        s.queue(addr(3), &datagram(9, 100));
        s.flush().await;
        assert_eq!(
            net.sends(),
            vec![
                gso_send(addr(1), 560, 100),
                gso_send(addr(2), 200, 100),
                FakeSend {
                    to: addr(3),
                    len: 100,
                    segment: None,
                },
            ]
        );
        let sent: Vec<(SocketAddr, Vec<u8>)> = net.sent();
        assert_eq!(sent.len(), 9);
        assert_eq!(sent[5], (addr(1), datagram(6, 60)));
        assert_eq!(sent[8], (addr(3), datagram(9, 100)));
    }

    #[tokio::test]
    async fn a_bigger_datagram_never_joins_a_run_and_is_not_cut() {
        let (mut s, net) = socket(64);
        s.queue(addr(1), &datagram(1, 100));
        s.queue(addr(1), &datagram(2, 100));
        s.queue(addr(1), &datagram(3, 200));
        s.queue(addr(1), &datagram(4, 50));
        s.queue(addr(1), &datagram(5, 50));
        s.flush().await;
        assert_eq!(
            net.sends(),
            vec![
                gso_send(addr(1), 200, 100),
                // The shorter one ends the run of 200.
                gso_send(addr(1), 250, 200),
                FakeSend {
                    to: addr(1),
                    len: 50,
                    segment: None,
                },
            ]
        );
        let lens: Vec<usize> = net.sent().iter().map(|(_, d)| d.len()).collect();
        assert_eq!(lens, vec![100, 100, 200, 50, 50]);
    }

    #[tokio::test]
    async fn gso_sends_keep_to_the_segment_and_byte_limits() {
        let (mut s, net) = socket(64);
        // 1,452 bytes: the biggest tunnel datagram. 45 fit in 65,507 bytes.
        for tag in 0..50 {
            s.queue(addr(1), &datagram(tag, 1452));
        }
        s.flush().await;
        let segments: Vec<usize> = net.sends().iter().map(|c| c.len / 1452).collect();
        assert_eq!(segments, vec![45, 5]);

        // With small datagrams the segment count is the limit: 64 queued, at most 64 per send.
        let (mut s, net) = socket(8);
        for tag in 0..20 {
            s.queue(addr(1), &datagram(tag, 10));
        }
        s.flush().await;
        let segments: Vec<usize> = net.sends().iter().map(|c| c.len / 10).collect();
        assert_eq!(segments, vec![8, 8, 4]);
        assert_eq!(net.sent().len(), 20);
    }

    #[tokio::test]
    async fn without_gso_every_datagram_is_its_own_send() {
        let (mut s, net) = socket(1);
        for tag in 0..3 {
            s.queue(addr(1), &datagram(tag, 100));
        }
        s.flush().await;
        assert!(net.sends().iter().all(|c| c.segment.is_none()));
        assert_eq!(net.sends().len(), 3);
    }

    #[tokio::test]
    async fn a_failed_gso_send_goes_out_one_by_one() {
        let (mut s, net) = socket(64);
        // The GSO send fails for a reason other than the path MTU; then the three go alone.
        net.script([Some(io::Error::other("refused once"))]);
        for tag in 0..3 {
            s.queue(addr(1), &datagram(tag, 100));
        }
        s.flush().await;
        assert_eq!(net.sent().len(), 3);
        assert!(net.sends().iter().all(|c| c.segment.is_none()));
        // GSO stays on for the next flush.
        for tag in 0..3 {
            s.queue(addr(1), &datagram(tag, 100));
        }
        s.flush().await;
        assert_eq!(net.sends().last().map(|c| c.segment), Some(Some(100)));
    }

    /// Queues `count` datagrams of `len` bytes to `to`, flushes, and returns the sends made.
    async fn flush_run(
        s: &mut BatchSocket<FakeIo>,
        net: &FakeNet,
        to: SocketAddr,
        count: u8,
        len: usize,
    ) -> Vec<FakeSend> {
        let before = net.sends().len();
        for tag in 0..count {
            s.queue(to, &datagram(tag, len));
        }
        s.flush().await;
        net.sends()[before..].to_vec()
    }

    fn one_by_one(sends: &[FakeSend], count: usize) -> bool {
        sends.len() == count && sends.iter().all(|c| c.segment.is_none())
    }

    /// One GSO send of `len` bytes in `segment`-byte datagrams.
    fn gso_send(to: SocketAddr, len: usize, segment: u16) -> FakeSend {
        FakeSend {
            to,
            len,
            segment: Some(segment),
        }
    }

    /// A GSO send refused as too big for the path MTU (EINVAL) is not tried again for every
    /// flush: runs to that address with that size or more go one by one at once. Smaller ones,
    /// and other addresses, still use GSO.
    #[tokio::test]
    async fn gso_too_big_for_the_path_is_not_tried_on_every_flush() {
        let (mut s, net) = socket(64);
        net.script([Some(io::Error::from(io::ErrorKind::InvalidInput))]);
        let sends = flush_run(&mut s, &net, addr(1), 3, 100).await;
        assert!(one_by_one(&sends, 3), "{sends:?}");

        // The same size, or a bigger one: one by one, with no failed GSO call first.
        for len in [100, 120] {
            let sends = flush_run(&mut s, &net, addr(1), 3, len).await;
            assert!(one_by_one(&sends, 3), "{len} bytes: {sends:?}");
        }
        // A smaller size to the same address, and the same size to another address: GSO.
        let sends = flush_run(&mut s, &net, addr(1), 3, 99).await;
        assert_eq!(sends, vec![gso_send(addr(1), 297, 99)]);
        let sends = flush_run(&mut s, &net, addr(2), 3, 100).await;
        assert_eq!(sends, vec![gso_send(addr(2), 300, 100)]);
        assert_eq!(net.sent().len(), 15);

        // A smaller size refused too lowers the size held back.
        net.script([Some(io::Error::from(io::ErrorKind::InvalidInput))]);
        let sends = flush_run(&mut s, &net, addr(1), 3, 80).await;
        assert!(one_by_one(&sends, 3), "{sends:?}");
        let sends = flush_run(&mut s, &net, addr(1), 3, 90).await;
        assert!(one_by_one(&sends, 3), "{sends:?}");
    }

    /// After `GSO_RETRY_AFTER` datagrams one by one, GSO is tried again: the path may have
    /// changed.
    #[tokio::test]
    async fn gso_is_tried_again_after_a_while() {
        let (mut s, net) = socket(64);
        net.script([Some(io::Error::from(io::ErrorKind::InvalidInput))]);
        let sends = flush_run(&mut s, &net, addr(1), 2, 100).await;
        assert!(one_by_one(&sends, 2), "{sends:?}");

        let mut held = 0;
        while held < GSO_RETRY_AFTER {
            let sends = flush_run(&mut s, &net, addr(1), 64, 100).await;
            assert!(sends.iter().all(|c| c.segment.is_none()), "after {held}");
            held += u32::try_from(sends.len()).expect("count");
        }
        // Exactly `GSO_RETRY_AFTER` went one by one: the next run tries GSO again.
        assert_eq!(held, GSO_RETRY_AFTER);
        let sends = flush_run(&mut s, &net, addr(1), 3, 100).await;
        assert_eq!(sends, vec![gso_send(addr(1), 300, 100)]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn gso_stays_off_after_the_device_refuses_it() {
        let (mut s, net) = socket(64);
        net.script([Some(io::Error::from_raw_os_error(libc::EIO))]);
        for tag in 0..3 {
            s.queue(addr(1), &datagram(tag, 100));
        }
        s.flush().await;
        for tag in 0..3 {
            s.queue(addr(1), &datagram(tag, 100));
        }
        s.flush().await;
        assert_eq!(net.sent().len(), 6);
        assert!(net.sends().iter().all(|c| c.segment.is_none()));
    }

    #[tokio::test]
    async fn a_send_only_socket_sends_and_refuses_to_receive() {
        let net = FakeNet::new(64);
        let mut s = BatchSocket::send_only(FakeIo(net.clone()));
        net.push_one(addr(1), &[1]);
        let mut out = Vec::new();
        let err = s.recv_batch(&mut out).await.expect_err("no receive");
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(out.is_empty());
        // The datagram is still there for the socket that receives.
        let mut r = BatchSocket::new(FakeIo(net.clone()));
        assert_eq!(batch(&mut r).await, vec![(addr(1), vec![1])]);
        for tag in 0..3 {
            s.queue(addr(2), &datagram(tag, 10));
        }
        s.flush().await;
        assert_eq!(net.sent().len(), 3);
    }

    #[tokio::test]
    async fn the_send_queue_holds_one_batch_at_most() {
        let (mut s, net) = socket(1);
        for tag in 0..=BATCH {
            let port = u16::try_from(tag).expect("port");
            s.queue(addr(port), &datagram(u8::try_from(tag).expect("tag"), 10));
        }
        s.flush().await;
        assert_eq!(net.sent().len(), BATCH);
    }
}
