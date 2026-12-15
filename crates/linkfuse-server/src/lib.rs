//! LinkFuse tunnel server core. It answers the one allowed client over UDP and moves its
//! packets to and from a packet device. Some parts are for Linux or Unix only: `batch` (batched
//! UDP: recvmmsg, GRO, GSO; other systems send one datagram per call), `measure::IcmpPinger`
//! (ping sockets), and the file owner and mode checks of `config` and `keyfile`. The Linux
//! daemon gives it a TUN device and that pinger; the tests give it an in-memory fake device
//! (`testing`) and `measure::FakePinger`.

#![forbid(unsafe_code)]

mod batch;
pub mod cli;
pub mod config;
mod core;
mod flows;
pub mod keyfile;
pub mod measure;
pub mod testing;

pub use crate::core::{
    DEFAULT_CLIENT_INNER, Ipv4Net, MAX_READ_BATCH, PacketDevice, ServerConfig, run, run_threads,
};

/// Checks the length of one read from a packet device. A read of 0 bytes means the device is
/// gone: it is an error, so the server stops (and systemd restarts it) instead of spinning.
pub fn checked_read_len(n: usize) -> std::io::Result<usize> {
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the packet device returned no data",
        ));
    }
    Ok(n)
}

#[cfg(test)]
mod lib_tests {
    #[test]
    fn an_empty_device_read_is_an_error() {
        let err = super::checked_read_len(0).expect_err("0 bytes");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(super::checked_read_len(1).expect("1 byte"), 1);
        assert_eq!(super::checked_read_len(1420).expect("full"), 1420);
    }
}
