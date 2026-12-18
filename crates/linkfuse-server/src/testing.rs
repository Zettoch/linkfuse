//! An in-memory packet device for tests. It never touches the real system.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};

use crate::{PacketDevice, ServerConfig};

/// How many packets each direction of the fake device holds.
const QUEUE: usize = 256;

/// The device side, given to the server.
#[derive(Debug)]
pub struct FakeDevice {
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
    written: mpsc::Sender<Vec<u8>>,
    /// The most packets one read gives (`PacketDevice::batch_size`), as a TUN device with
    /// offload.
    batch: usize,
}

/// The test side: puts packets into the device and reads what the server wrote to it.
#[derive(Debug)]
pub struct FakeDeviceHandle {
    incoming: mpsc::Sender<Vec<u8>>,
    written: mpsc::Receiver<Vec<u8>>,
}

/// A new fake device and its handle.
pub fn fake_device() -> (Arc<FakeDevice>, FakeDeviceHandle) {
    fake_device_batched(1)
}

/// A new fake device whose reads give up to `batch` packets at once, and its handle.
pub fn fake_device_batched(batch: usize) -> (Arc<FakeDevice>, FakeDeviceHandle) {
    let (in_tx, in_rx) = mpsc::channel(QUEUE);
    let (out_tx, out_rx) = mpsc::channel(QUEUE);
    let device = FakeDevice {
        incoming: Mutex::new(in_rx),
        written: out_tx,
        batch: batch.max(1),
    };
    let handle = FakeDeviceHandle {
        incoming: in_tx,
        written: out_rx,
    };
    (Arc::new(device), handle)
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the fake device was closed")
}

impl FakeDeviceHandle {
    /// A packet arrives at the device, as if from the internet side. The server reads it.
    pub async fn inject(&self, packet: &[u8]) -> io::Result<()> {
        self.incoming
            .send(packet.to_vec())
            .await
            .map_err(|_| closed())
    }

    /// How many injected packets the server has not read yet.
    pub fn pending(&self) -> usize {
        self.incoming.max_capacity() - self.incoming.capacity()
    }

    /// The next packet the server wrote to the device, or `None` after `wait`.
    pub async fn next_written(&mut self, wait: Duration) -> Option<Vec<u8>> {
        tokio::time::timeout(wait, self.written.recv())
            .await
            .ok()
            .flatten()
    }
}

impl PacketDevice for FakeDevice {
    /// Like a real device, a packet longer than `buf` is cut to its length.
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let packet = self.incoming.lock().await.recv().await.ok_or_else(closed)?;
        let n = packet.len().min(buf.len());
        buf[..n].copy_from_slice(&packet[..n]);
        Ok(n)
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.written
            .send(packet.to_vec())
            .await
            .map_err(|_| closed())
    }

    fn batch_size(&self) -> usize {
        self.batch
    }

    /// Waits for one packet, then takes those already there, up to the buffers given.
    async fn recv_batch(&self, bufs: &mut [Vec<u8>], lens: &mut [usize]) -> io::Result<usize> {
        let mut incoming = self.incoming.lock().await;
        let want = bufs.len().min(lens.len());
        let mut n = 0;
        while n < want {
            let packet = if n == 0 {
                incoming.recv().await.ok_or_else(closed)?
            } else {
                match incoming.try_recv() {
                    Ok(packet) => packet,
                    Err(_) => break,
                }
            };
            let len = packet.len().min(bufs[n].len());
            bufs[n][..len].copy_from_slice(&packet[..len]);
            lens[n] = len;
            n += 1;
        }
        Ok(n)
    }
}

/// Runs the server as `crate::run` does, but on the time `clock` gives. A test that pauses
/// tokio's clock passes that one, so both ends of a tunnel see the same time.
pub async fn run_with_clock<D: PacketDevice + 'static>(
    cfg: ServerConfig,
    socket: UdpSocket,
    dev: Arc<D>,
    clock: impl Fn() -> Instant + Send + Sync + 'static,
) -> io::Result<()> {
    crate::core::run_with_clock(cfg, socket, dev, Arc::new(clock)).await
}
