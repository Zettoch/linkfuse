//! Which program owns a local socket (for the tunnel's app list).
//!
//! One of the small places in LinkFuse that use `unsafe` (with `iface/windows.rs`, `clock`,
//! `desktop` and `hardening`), in the private `imp` module only. It asks Windows for its TCP and
//! UDP tables (`GetExtendedTcpTable`, `GetExtendedUdpTable`) into a buffer of our own, then for
//! the owning program's path (`OpenProcess` + `QueryFullProcessImageNameW`). The tables are
//! decoded with safe code.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// TCP or UDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

/// How long a PID's program name is trusted. Windows reuses PIDs, so for up to this long a new
/// program with a reused PID can be taken for the old one. That is the accepted limit.
const NAME_TTL: Duration = Duration::from_secs(10);
/// At most this many PIDs are remembered.
const NAME_CACHE_MAX: usize = 1024;

static NAMES: LazyLock<Mutex<NameCache>> = LazyLock::new(|| Mutex::new(NameCache::new(NAME_CACHE_MAX, NAME_TTL)));

/// The lower-case file name (for example `discord.exe`) of the program that owns the local
/// socket `local`. A socket bound to `0.0.0.0` with the same port matches too.
///
/// `None` when no socket matches, when Windows itself owns it (PID 0 or 4), or when the
/// program can't be asked (for example access denied).
///
/// This makes blocking Win32 calls: it reads the whole TCP or UDP table (under 0.1 ms on a
/// normal PC, more with many connections) and, when the PID isn't cached, opens the process. Don't call it
/// on an async worker thread: use `tokio::task::spawn_blocking`, or better one dedicated thread
/// that takes lookups from a queue, so a slow lookup never holds up packets.
pub fn owner_exe(proto: Proto, local: SocketAddrV4) -> Option<String> {
    let pid = imp::owner_pid(proto, local)?;
    if pid == 0 || pid == 4 {
        // The idle process and System: no program file to match.
        return None;
    }
    let now = Instant::now();
    if let Some(hit) = NAMES.lock().unwrap_or_else(PoisonError::into_inner).get(pid, now) {
        return hit;
    }
    // The lock isn't held while Windows is asked.
    let name = imp::exe_path(pid).as_deref().and_then(file_name);
    NAMES.lock().unwrap_or_else(PoisonError::into_inner).insert(pid, name.clone(), now);
    name
}

/// The lower-case file name part of a full path, `None` if empty.
fn file_name(path: &str) -> Option<String> {
    let name = path.rsplit(['\\', '/']).next()?;
    (!name.is_empty()).then(|| name.to_lowercase())
}

/// One row of a connection table, decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Row {
    addr: Ipv4Addr,
    port: u16,
    pid: u32,
}

/// Decode the address, port and PID fields of a table row. Windows writes the address and the
/// port in network byte order; the port is in the first two bytes of its 4-byte field.
fn decode_row(addr: u32, port: u32, pid: u32) -> Row {
    let p = port.to_ne_bytes();
    Row { addr: Ipv4Addr::from(addr.to_ne_bytes()), port: u16::from_be_bytes([p[0], p[1]]), pid }
}

/// The PID that owns `local` among `rows`: a socket bound to exactly that address first, else
/// one bound to `0.0.0.0` with the same port. Rows with PID 0 (TCP connections closing in
/// TIME_WAIT) belong to nobody and are skipped.
fn find_pid(rows: impl IntoIterator<Item = Row>, local: SocketAddrV4) -> Option<u32> {
    let mut wildcard = None;
    for row in rows {
        if row.port != local.port() || row.pid == 0 {
            continue;
        }
        if row.addr == *local.ip() {
            return Some(row.pid);
        }
        if row.addr.is_unspecified() && wildcard.is_none() {
            wildcard = Some(row.pid);
        }
    }
    wildcard
}

/// The rows of a table that Windows wrote into `buf`: first the row count, then the rows, each
/// `row_words` 32-bit fields. Only rows that are both counted and inside the buffer are read.
/// `fields` picks the address, port and PID field of a row.
fn table_rows(buf: &[u32], row_words: usize, fields: (usize, usize, usize)) -> impl Iterator<Item = Row> + '_ {
    let count = buf.first().copied().unwrap_or(0) as usize;
    let body = buf.get(1..).unwrap_or(&[]);
    body.chunks_exact(row_words).take(count).map(move |r| decode_row(r[fields.0], r[fields.1], r[fields.2]))
}

/// PID → program name, each answer kept for a while. Programs that can't be asked are kept as
/// `None` too, so they aren't asked again for every new flow.
struct NameCache {
    entries: HashMap<u32, (Instant, Option<String>)>,
    max: usize,
    ttl: Duration,
}

impl NameCache {
    fn new(max: usize, ttl: Duration) -> NameCache {
        NameCache { entries: HashMap::new(), max: max.max(1), ttl }
    }

    /// `Some(answer)` if `pid` was looked up less than `ttl` before `now`.
    fn get(&self, pid: u32, now: Instant) -> Option<Option<String>> {
        let (at, name) = self.entries.get(&pid)?;
        (now.saturating_duration_since(*at) < self.ttl).then(|| name.clone())
    }

    fn insert(&mut self, pid: u32, name: Option<String>, now: Instant) {
        if self.entries.len() >= self.max && !self.entries.contains_key(&pid) {
            let ttl = self.ttl;
            self.entries.retain(|_, (at, _)| now.saturating_duration_since(*at) < ttl);
            if self.entries.len() >= self.max {
                let oldest = self.entries.iter().min_by_key(|(_, (at, _))| *at).map(|(pid, _)| *pid);
                if let Some(oldest) = oldest {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries.insert(pid, (now, name));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use super::{Proto, find_pid, table_rows};
    use std::ffi::OsString;
    use std::net::SocketAddrV4;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
        UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::AF_INET;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};
    use windows::core::PWSTR;

    /// A table never gets a bigger buffer than this (16 MiB, about 700,000 TCP rows).
    const MAX_TABLE_BYTES: u32 = 16 << 20;
    /// The table grows between the size call and the read; ask again at most this often.
    const ATTEMPTS: usize = 4;
    /// Longest program path read, in UTF-16 units (the longest path Windows allows).
    const MAX_PATH_UNITS: usize = 32 * 1024;

    // The rows are read as 32-bit fields; check the layout the decoding relies on.
    const TCP_ROW_WORDS: usize = 6;
    const UDP_ROW_WORDS: usize = 3;
    const _: () = assert!(size_of::<MIB_TCPROW_OWNER_PID>() == TCP_ROW_WORDS * 4);
    const _: () = assert!(size_of::<MIB_UDPROW_OWNER_PID>() == UDP_ROW_WORDS * 4);

    pub fn owner_pid(proto: Proto, local: SocketAddrV4) -> Option<u32> {
        let buf = read_table(proto)?;
        match proto {
            // dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid.
            Proto::Tcp => find_pid(table_rows(&buf, TCP_ROW_WORDS, (1, 2, 5)), local),
            // dwLocalAddr, dwLocalPort, dwOwningPid.
            Proto::Udp => find_pid(table_rows(&buf, UDP_ROW_WORDS, (0, 1, 2)), local),
        }
    }

    /// One call to Windows: fill `buf` (or only report the size when `buf` is `None`).
    fn call(proto: Proto, buf: Option<&mut [u32]>, size: &mut u32) -> u32 {
        let ptr = buf.map(|b| b.as_mut_ptr().cast());
        let af = u32::from(AF_INET.0);
        // SAFETY: `ptr` is `None` (size query) or points to our own buffer of at least `*size`
        // bytes (the caller sets `*size` to the buffer's length), 4-byte aligned, which outlives
        // the call. Windows writes at most `*size` bytes and doesn't keep the pointer.
        unsafe {
            match proto {
                Proto::Tcp => GetExtendedTcpTable(ptr, size, false, af, TCP_TABLE_OWNER_PID_ALL, 0),
                Proto::Udp => GetExtendedUdpTable(ptr, size, false, af, UDP_TABLE_OWNER_PID, 0),
            }
        }
    }

    /// The table as 32-bit words, `None` on any error or if it would be too big.
    fn read_table(proto: Proto) -> Option<Vec<u32>> {
        let mut size = 0u32;
        let first = call(proto, None, &mut size);
        if first != ERROR_INSUFFICIENT_BUFFER.0 && first != NO_ERROR.0 {
            return None;
        }
        for _ in 0..ATTEMPTS {
            // Some room for rows added before the next call.
            let want = size.saturating_add(size / 8).saturating_add(1024);
            if want > MAX_TABLE_BYTES {
                return None;
            }
            let mut buf = vec![0u32; (want as usize).div_ceil(4)];
            let mut len = u32::try_from(buf.len() * 4).ok()?;
            match call(proto, Some(&mut buf), &mut len) {
                r if r == NO_ERROR.0 => return Some(buf),
                r if r == ERROR_INSUFFICIENT_BUFFER.0 => size = len,
                _ => return None,
            }
        }
        None
    }

    /// Closes the process handle on every path.
    struct Process(HANDLE);

    impl Drop for Process {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful `OpenProcess` and is closed only here.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    /// The full path of process `pid`'s program, `None` if it can't be asked.
    pub fn exe_path(pid: u32) -> Option<String> {
        // SAFETY: no pointers; the handle returned is owned by `Process`, which closes it.
        let process = Process(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?);
        let mut buf = vec![0u16; MAX_PATH_UNITS];
        let mut len = u32::try_from(buf.len()).ok()?;
        // SAFETY: `buf` is ours, `len` units long, and outlives the call. Windows writes at most
        // `len` units and sets `len` to the units written (without the NUL).
        unsafe { QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) }.ok()?;
        let len = (len as usize).min(buf.len());
        Some(OsString::from_wide(&buf[..len]).to_string_lossy().into_owned())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Proto;
    use std::net::SocketAddrV4;

    pub fn owner_pid(_proto: Proto, _local: SocketAddrV4) -> Option<u32> {
        None
    }

    pub fn exe_path(_pid: u32) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};

    fn this_exe() -> String {
        let exe = std::env::current_exe().expect("current exe");
        exe.file_name().expect("file name").to_string_lossy().to_lowercase()
    }

    fn v4(addr: std::net::SocketAddr) -> SocketAddrV4 {
        match addr {
            std::net::SocketAddr::V4(a) => a,
            std::net::SocketAddr::V6(_) => panic!("not IPv4"),
        }
    }

    fn row_bytes(ip: [u8; 4], port: u16, pid: u32) -> Row {
        // How Windows lays the fields out in memory: both in network byte order, the port in
        // the first two bytes of its 4-byte field.
        let [hi, lo] = port.to_be_bytes();
        decode_row(u32::from_ne_bytes(ip), u32::from_ne_bytes([hi, lo, 0, 0]), pid)
    }

    #[cfg(windows)]
    #[test]
    fn own_listening_socket_maps_to_this_test_exe() {
        let tcp = TcpListener::bind("127.0.0.1:0").expect("tcp bind");
        let udp = UdpSocket::bind("127.0.0.1:0").expect("udp bind");
        let me = this_exe();
        assert_eq!(owner_exe(Proto::Tcp, v4(tcp.local_addr().expect("addr"))).as_deref(), Some(&*me));
        assert_eq!(owner_exe(Proto::Udp, v4(udp.local_addr().expect("addr"))).as_deref(), Some(&*me));
    }

    #[cfg(windows)]
    #[test]
    fn wildcard_bound_socket_is_found() {
        // UDP only: a TCP listener on 0.0.0.0 can make Windows Firewall ask about the test exe.
        let udp = UdpSocket::bind("0.0.0.0:0").expect("udp bind");
        let port = udp.local_addr().expect("addr").port();
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        assert_eq!(owner_exe(Proto::Udp, local), Some(this_exe()));
    }

    #[cfg(windows)]
    #[test]
    fn unknown_port_is_none() {
        let tcp = TcpListener::bind("127.0.0.1:0").expect("tcp bind");
        let tcp_addr = v4(tcp.local_addr().expect("addr"));
        drop(tcp);
        let udp = UdpSocket::bind("127.0.0.1:0").expect("udp bind");
        let udp_addr = v4(udp.local_addr().expect("addr"));
        drop(udp);
        assert_eq!(owner_exe(Proto::Tcp, tcp_addr), None);
        assert_eq!(owner_exe(Proto::Udp, udp_addr), None);
    }

    #[cfg(windows)]
    #[test]
    fn tcp_and_udp_are_kept_apart() {
        // Other tests run in parallel and may hold a UDP socket on the same port number (TCP and
        // UDP ports are separate), so try several ports until none of them has a UDP twin.
        for _ in 0..20 {
            let tcp = TcpListener::bind("127.0.0.1:0").expect("tcp bind");
            let addr = v4(tcp.local_addr().expect("addr"));
            assert_eq!(owner_exe(Proto::Tcp, addr), Some(this_exe()));
            if owner_exe(Proto::Udp, addr).is_none() {
                return;
            }
        }
        panic!("every TCP port tried also had a UDP socket");
    }

    /// What one lookup costs: `cargo test -p linkfuse-core lookup_cost -- --ignored --nocapture`.
    #[cfg(windows)]
    #[test]
    #[ignore = "a measurement, not a check"]
    fn lookup_cost() {
        let tcp = TcpListener::bind("127.0.0.1:0").expect("tcp bind");
        let udp = UdpSocket::bind("127.0.0.1:0").expect("udp bind");
        for (proto, addr) in [(Proto::Tcp, tcp.local_addr()), (Proto::Udp, udp.local_addr())] {
            let addr = v4(addr.expect("addr"));
            let start = Instant::now();
            let runs = 200u32;
            for _ in 0..runs {
                assert!(owner_exe(proto, addr).is_some());
            }
            println!("{proto:?}: {:?} per lookup (name cached)", start.elapsed() / runs);
        }
    }

    #[test]
    fn file_name_is_the_last_part_lower_case() {
        assert_eq!(file_name(r"C:\Program Files\Discord\Discord.EXE").as_deref(), Some("discord.exe"));
        assert_eq!(file_name("plain.exe").as_deref(), Some("plain.exe"));
        assert_eq!(file_name(r"C:\dir\"), None);
        assert_eq!(file_name(""), None);
    }

    #[test]
    fn table_rows_stop_at_the_count_and_the_buffer() {
        let row = |port: u16, pid: u32| {
            let [hi, lo] = port.to_be_bytes();
            [u32::from_ne_bytes([127, 0, 0, 1]), u32::from_ne_bytes([hi, lo, 0, 0]), pid]
        };
        let mut buf = vec![2u32];
        for (port, pid) in [(1, 10), (2, 20), (3, 30)] {
            buf.extend(row(port, pid));
        }
        // The count says 2: the third row is not read.
        assert_eq!(table_rows(&buf, 3, (0, 1, 2)).map(|r| r.pid).collect::<Vec<_>>(), [10, 20]);
        // A count larger than the buffer: only whole rows inside it.
        buf[0] = 1_000_000;
        buf.pop();
        assert_eq!(table_rows(&buf, 3, (0, 1, 2)).map(|r| r.pid).collect::<Vec<_>>(), [10, 20]);
        assert_eq!(table_rows(&[], 3, (0, 1, 2)).count(), 0);
    }

    #[test]
    fn port_and_address_byte_order() {
        let row = row_bytes([192, 168, 1, 20], 8080, 1234);
        assert_eq!(row, Row { addr: Ipv4Addr::new(192, 168, 1, 20), port: 8080, pid: 1234 });
        // The same row as the numbers a little-endian PC reads from the table.
        #[cfg(target_endian = "little")]
        assert_eq!(decode_row(0x1401_a8c0, 0x0000_901f, 7), Row { addr: Ipv4Addr::new(192, 168, 1, 20), port: 8080, pid: 7 });
        // The upper half of the port field is ignored.
        let [hi, lo] = 443u16.to_be_bytes();
        assert_eq!(decode_row(0, u32::from_ne_bytes([hi, lo, 0xab, 0xcd]), 1).port, 443);
    }

    #[test]
    fn matching_prefers_the_exact_address_then_the_wildcard() {
        let local = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 5), 5000);
        let exact = Row { addr: Ipv4Addr::new(10, 0, 0, 5), port: 5000, pid: 11 };
        let wildcard = Row { addr: Ipv4Addr::UNSPECIFIED, port: 5000, pid: 22 };
        let other_ip = Row { addr: Ipv4Addr::new(10, 0, 0, 6), port: 5000, pid: 33 };
        let other_port = Row { addr: Ipv4Addr::new(10, 0, 0, 5), port: 5001, pid: 44 };
        // TIME_WAIT rows have PID 0 and belong to nobody.
        let closing = Row { addr: Ipv4Addr::new(10, 0, 0, 5), port: 5000, pid: 0 };
        assert_eq!(find_pid([closing, wildcard, exact], local), Some(11));
        assert_eq!(find_pid([closing, other_ip, wildcard], local), Some(22));
        assert_eq!(find_pid([closing, other_ip, other_port], local), None);
    }

    #[test]
    fn cache_expires_after_10_s() {
        let t0 = Instant::now();
        let mut cache = NameCache::new(1024, Duration::from_secs(10));
        cache.insert(100, Some("a.exe".into()), t0);
        cache.insert(200, None, t0);
        assert_eq!(cache.get(100, t0 + Duration::from_millis(9_999)), Some(Some("a.exe".into())));
        assert_eq!(cache.get(200, t0 + Duration::from_millis(9_999)), Some(None));
        assert_eq!(cache.get(100, t0 + Duration::from_secs(10)), None);
        assert_eq!(cache.get(200, t0 + Duration::from_secs(11)), None);
        assert_eq!(cache.get(300, t0), None);
    }

    #[test]
    fn cache_is_bounded() {
        let t0 = Instant::now();
        let mut cache = NameCache::new(4, Duration::from_secs(10));
        for pid in 0..10u32 {
            cache.insert(pid, Some(format!("p{pid}.exe")), t0 + Duration::from_millis(u64::from(pid)));
            assert!(cache.len() <= 4, "{} entries", cache.len());
        }
        // The newest stay, the oldest went.
        let now = t0 + Duration::from_millis(20);
        assert_eq!(cache.get(9, now), Some(Some("p9.exe".into())));
        assert_eq!(cache.get(0, now), None);
        // Expired entries make room first.
        let later = t0 + Duration::from_secs(30);
        cache.insert(50, None, later);
        assert_eq!(cache.len(), 1);
    }

    // ---- Added by the tester (Task 11). ----

    /// A TCP table as Windows lays it out: count, then 6 words per row
    /// (state, local addr, local port, remote addr, remote port, pid).
    fn tcp_words(rows: &[([u8; 4], u16, u32)]) -> Vec<u32> {
        let mut buf = vec![u32::try_from(rows.len()).expect("count")];
        for &(ip, port, pid) in rows {
            let [hi, lo] = port.to_be_bytes();
            buf.extend([2, u32::from_ne_bytes(ip), u32::from_ne_bytes([hi, lo, 0, 0]), 0, 0, pid]);
        }
        buf
    }

    fn tcp_rows(buf: &[u32]) -> Vec<Row> {
        table_rows(buf, 6, (1, 2, 5)).collect()
    }

    #[test]
    fn rows_count_zero_and_short_buffers() {
        assert!(tcp_rows(&[]).is_empty());
        assert!(tcp_rows(&[0]).is_empty());
        let mut buf = tcp_words(&[([1, 2, 3, 4], 80, 9)]);
        buf[0] = 0;
        assert!(tcp_rows(&buf).is_empty());
        // Header only, count says 5.
        assert!(tcp_rows(&[5]).is_empty());
        // Header plus a part of a row.
        assert!(tcp_rows(&[1, 2, 3, 4, 5]).is_empty());
        // Count 2, one whole row and 5 words.
        let mut buf = tcp_words(&[([1, 2, 3, 4], 80, 9), ([5, 6, 7, 8], 81, 10)]);
        buf.pop();
        assert_eq!(tcp_rows(&buf).len(), 1);
        // Count u32::MAX must not overflow.
        let mut buf = tcp_words(&[([1, 2, 3, 4], 80, 9)]);
        buf[0] = u32::MAX;
        assert_eq!(tcp_rows(&buf).len(), 1);
    }

    #[test]
    fn rows_with_trailing_words() {
        let mut buf = tcp_words(&[([10, 0, 0, 1], 1, 100), ([10, 0, 0, 2], 2, 200)]);
        buf.extend([0xdead_beef, 0xdead_beef, 0xdead_beef]);
        assert_eq!(tcp_rows(&buf).iter().map(|r| r.pid).collect::<Vec<_>>(), [100, 200]);
        buf[0] = 3;
        assert_eq!(tcp_rows(&buf).len(), 2);
    }

    #[test]
    fn rows_ports_and_addresses_at_the_edges() {
        let buf = tcp_words(&[
            ([192, 168, 1, 255], 65535, u32::MAX),
            ([255, 255, 255, 255], 0, 1),
            ([0, 0, 0, 0], 1, 2),
            ([1, 2, 3, 4], 0x0102, 3),
            ([128, 0, 0, 1], 256, 4),
        ]);
        let rows = tcp_rows(&buf);
        assert_eq!(rows[0], Row { addr: Ipv4Addr::new(192, 168, 1, 255), port: 65535, pid: u32::MAX });
        assert_eq!(rows[1], Row { addr: Ipv4Addr::BROADCAST, port: 0, pid: 1 });
        assert_eq!(rows[2], Row { addr: Ipv4Addr::UNSPECIFIED, port: 1, pid: 2 });
        assert_eq!(rows[3], Row { addr: Ipv4Addr::new(1, 2, 3, 4), port: 0x0102, pid: 3 });
        assert_eq!(rows[4], Row { addr: Ipv4Addr::new(128, 0, 0, 1), port: 256, pid: 4 });
    }

    #[test]
    fn udp_layout_rows() {
        let [hi, lo] = 53u16.to_be_bytes();
        let buf = [2u32, u32::from_ne_bytes([127, 0, 0, 1]), u32::from_ne_bytes([hi, lo, 0, 0]), 7, 0, 0, 8];
        let rows: Vec<Row> = table_rows(&buf, 3, (0, 1, 2)).collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0], Row { addr: Ipv4Addr::LOCALHOST, port: 53, pid: 7 });
        assert_eq!(rows[1], Row { addr: Ipv4Addr::UNSPECIFIED, port: 0, pid: 8 });
    }

    #[test]
    fn matching_several_rows_for_one_port() {
        let local = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 7000);
        let r = |ip: [u8; 4], port, pid| Row { addr: Ipv4Addr::from(ip), port, pid };
        // Listener plus accepted connections on one port: found.
        let rows = [r([127, 0, 0, 1], 7000, 5), r([127, 0, 0, 1], 7000, 5), r([127, 0, 0, 1], 7000, 0)];
        assert_eq!(find_pid(rows, local), Some(5));
        // A wildcard listed first loses to an exact row listed later.
        assert_eq!(find_pid([r([0; 4], 7000, 1), r([127, 0, 0, 1], 7000, 2)], local), Some(2));
        // The first live wildcard wins; PID 0 wildcards are skipped.
        assert_eq!(find_pid([r([0; 4], 7000, 0), r([0; 4], 7000, 3), r([0; 4], 7000, 4)], local), Some(3));
        assert_eq!(find_pid([r([127, 0, 0, 1], 7000, 0), r([0; 4], 7000, 0)], local), None);
        assert_eq!(find_pid([r([127, 0, 0, 2], 7000, 9)], local), None);
        assert_eq!(find_pid([], local), None);
        let edge = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 255), 65535);
        assert_eq!(find_pid([r([192, 168, 1, 255], 65535, 6)], edge), Some(6));
        assert_eq!(find_pid([r([192, 168, 1, 255], 65535, 6)], SocketAddrV4::new(*edge.ip(), 0)), None);
    }

    #[test]
    fn find_pid_from_a_hand_built_table() {
        let buf = tcp_words(&[([10, 1, 2, 3], 4000, 0), ([0, 0, 0, 0], 4000, 77), ([10, 1, 2, 3], 4001, 88)]);
        let at = |port| SocketAddrV4::new(Ipv4Addr::new(10, 1, 2, 3), port);
        assert_eq!(find_pid(table_rows(&buf, 6, (1, 2, 5)), at(4000)), Some(77));
        assert_eq!(find_pid(table_rows(&buf, 6, (1, 2, 5)), at(4001)), Some(88));
    }

    #[cfg(windows)]
    #[test]
    fn tcp_client_connection_maps_to_this_exe() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let server_addr = listener.local_addr().expect("addr");
        let client = std::net::TcpStream::connect(server_addr).expect("connect");
        let (accepted, _) = listener.accept().expect("accept");
        let me = this_exe();
        assert_eq!(owner_exe(Proto::Tcp, v4(client.local_addr().expect("addr"))), Some(me.clone()));
        // Listener plus accepted connection share the port: still this exe.
        assert_eq!(owner_exe(Proto::Tcp, v4(server_addr)), Some(me));
        drop(accepted);
    }

    #[cfg(windows)]
    #[test]
    fn connected_udp_socket_maps_to_this_exe() {
        let peer = UdpSocket::bind("127.0.0.1:0").expect("bind peer");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
        sock.connect(peer.local_addr().expect("addr")).expect("connect");
        assert_eq!(owner_exe(Proto::Udp, v4(sock.local_addr().expect("addr"))), Some(this_exe()));
    }

    #[cfg(windows)]
    #[test]
    fn socket_on_other_loopback_address_is_exact() {
        let Ok(tcp) = TcpListener::bind("127.0.0.2:0") else {
            eprintln!("skipped: 127.0.0.2 can't be bound here");
            return;
        };
        let addr = v4(tcp.local_addr().expect("addr"));
        assert_eq!(owner_exe(Proto::Tcp, addr), Some(this_exe()));
        assert_eq!(owner_exe(Proto::Tcp, SocketAddrV4::new(Ipv4Addr::LOCALHOST, addr.port())), None);
    }

    #[cfg(windows)]
    #[test]
    fn closed_connection_is_none_afterwards() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let client = std::net::TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (accepted, _) = listener.accept().expect("accept");
        let client_addr = v4(client.local_addr().expect("addr"));
        assert_eq!(owner_exe(Proto::Tcp, client_addr), Some(this_exe()));
        drop(client);
        drop(accepted);
        drop(listener);
        // The row may linger in TIME_WAIT with PID 0, or be gone: both give None.
        assert_eq!(owner_exe(Proto::Tcp, client_addr), None);
    }

    #[cfg(windows)]
    #[test]
    fn lookups_from_several_threads() {
        let tcp = TcpListener::bind("127.0.0.1:0").expect("bind");
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let (ta, ua) = (v4(tcp.local_addr().expect("addr")), v4(udp.local_addr().expect("addr")));
        let me = this_exe();
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let me = me.clone();
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        let (proto, addr) = if i % 2 == 0 { (Proto::Tcp, ta) } else { (Proto::Udp, ua) };
                        assert_eq!(owner_exe(proto, addr), Some(me.clone()));
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("thread");
        }
    }

    #[test]
    fn file_name_edge_cases() {
        assert_eq!(file_name("C:/Program Files/App/App.exe").as_deref(), Some("app.exe"));
        assert_eq!(file_name(r"\\?\C:\Tools\Tool.exe").as_deref(), Some("tool.exe"));
        assert_eq!(file_name(r"\Device\HarddiskVolume3\Windows\System32\Svchost.exe").as_deref(), Some("svchost.exe"));
        assert_eq!(file_name(r"C:\x\UPPER.EXE").as_deref(), Some("upper.exe"));
        assert_eq!(file_name(r"C:\x\noext").as_deref(), Some("noext"));
        assert_eq!(file_name("C:/dir/"), None);
        assert_eq!(file_name(r"C:\a/b\c.exe").as_deref(), Some("c.exe"));
        assert_eq!(file_name("\\"), None);
        assert_eq!(file_name("/"), None);
        assert_eq!(file_name(r"C:\dir\Ünï.EXE").as_deref(), Some("ünï.exe"));
    }

    #[test]
    fn cache_refresh_and_failed_lookups() {
        let t0 = Instant::now() + Duration::from_secs(100);
        let mut c = NameCache::new(1024, Duration::from_secs(10));
        c.insert(1, Some("a.exe".into()), t0);
        // A clock reading earlier than the insert: a hit, no panic.
        assert_eq!(c.get(1, t0 - Duration::from_secs(1)), Some(Some("a.exe".into())));
        c.insert(1, Some("b.exe".into()), t0 + Duration::from_secs(9));
        assert_eq!(c.get(1, t0 + Duration::from_secs(15)), Some(Some("b.exe".into())));
        assert_eq!(c.get(1, t0 + Duration::from_secs(19)), None);
        // A failed lookup is cached: Some(None), not a miss.
        c.insert(2, None, t0);
        assert_eq!(c.get(2, t0 + Duration::from_secs(1)), Some(None));
    }

    #[test]
    fn cache_at_1024_evicts_the_oldest() {
        let t0 = Instant::now();
        let mut c = NameCache::new(NAME_CACHE_MAX, NAME_TTL);
        for pid in 0..1024u32 {
            c.insert(pid, Some(format!("p{pid}")), t0 + Duration::from_millis(u64::from(pid)));
        }
        assert_eq!(c.len(), 1024);
        let now = t0 + Duration::from_secs(2);
        // Updating a present pid at capacity doesn't evict.
        c.insert(500, None, now);
        assert_eq!(c.len(), 1024);
        assert!(c.get(0, now).is_some());
        // A new pid evicts exactly the oldest (pid 0).
        c.insert(5000, None, now);
        assert_eq!(c.len(), 1024);
        assert_eq!(c.get(0, now), None);
        assert!(c.get(1, now).is_some());
        assert!(c.get(5000, now).is_some());
        for pid in 6000..9000u32 {
            c.insert(pid, None, now + Duration::from_millis(u64::from(pid)));
            assert!(c.len() <= 1024);
        }
    }

    #[test]
    fn cache_with_max_zero_holds_one() {
        let t0 = Instant::now();
        let mut c = NameCache::new(0, Duration::from_secs(10));
        c.insert(1, None, t0);
        c.insert(2, None, t0 + Duration::from_millis(1));
        assert_eq!(c.len(), 1);
        assert_eq!(c.get(2, t0 + Duration::from_millis(2)), Some(None));
    }

    #[test]
    fn cache_used_from_several_threads() {
        let cache = std::sync::Arc::new(Mutex::new(NameCache::new(64, Duration::from_secs(10))));
        let t0 = Instant::now();
        let handles: Vec<_> = (0..8u32)
            .map(|t| {
                let cache = std::sync::Arc::clone(&cache);
                std::thread::spawn(move || {
                    for i in 0..500u32 {
                        let pid = t * 1000 + i;
                        let now = t0 + Duration::from_millis(u64::from(i));
                        let mut g = cache.lock().unwrap_or_else(PoisonError::into_inner);
                        g.insert(pid, Some(format!("{pid}.exe")), now);
                        assert!(g.len() <= 64);
                        if let Some(Some(name)) = g.get(pid, now) {
                            assert_eq!(name, format!("{pid}.exe"));
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("thread");
        }
        assert!(cache.lock().unwrap_or_else(PoisonError::into_inner).len() <= 64);
    }
}
