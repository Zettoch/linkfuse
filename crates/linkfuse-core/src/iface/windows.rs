//! Windows adapter listing via `GetAdaptersAddresses` (iphlpapi).
//!
//! One of the six small places in LinkFuse that use `unsafe` (with `clock`, `desktop`,
//! `hardening`, `procinfo` and `secret`). Every unsafe block here only reads the linked list the OS wrote into our own,
//! correctly sized and aligned buffer, and that buffer stays alive for the whole parse.
#![allow(unsafe_code)]

use super::{Error, Interface, classify, dns_servers, parse_adapter_guid, sanitize_label};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows::core::{PSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, IpSuffixOriginRandom, NL_DAD_STATE,
    NL_SUFFIX_ORIGIN, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};

/// Upper bound on adapters we will walk, in case the list is ever malformed.
const MAX_ADAPTERS: usize = 512;
const MAX_ADDRS_PER_ADAPTER: usize = 256;

pub fn list() -> Result<Vec<Interface>, Error> {
    // DNS servers are included: whole-system mode asks a link's own DNS servers for direct names.
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 16 * 1024;

    // The adapter set can grow between calls, so retry a few times on ERROR_BUFFER_OVERFLOW.
    for _ in 0..4 {
        // u64 elements give 8-byte alignment, which IP_ADAPTER_ADDRESSES_LH requires.
        let mut buf: Vec<u64> = vec![0; (size as usize).div_ceil(8)];
        let ptr = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();

        // SAFETY: `ptr` points to a writable buffer of at least `size` bytes that outlives the call.
        let ret = unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC.0), flags, None, Some(ptr), &mut size) };

        if ret == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if ret == ERROR_NO_DATA.0 {
            return Ok(Vec::new());
        }
        if ret != ERROR_SUCCESS.0 {
            return Err(Error::Os(ret));
        }
        // SAFETY: on success the OS filled `buf` with a valid, null-terminated linked list of
        // adapters whose pointers all point inside `buf`, which is still alive here.
        return Ok(unsafe { parse(ptr) });
    }
    Err(Error::Os(ERROR_BUFFER_OVERFLOW.0))
}

/// # Safety
/// `first` must be the head of an adapter list written by a successful `GetAdaptersAddresses`
/// call, and the buffer holding it must stay alive for the duration of this call.
unsafe fn parse(first: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<Interface> {
    let mut out = Vec::new();
    let mut p = first;

    // SAFETY (whole loop): every pointer followed comes from the OS-written list (see contract).
    while let Some(a) = unsafe { p.as_ref() } {
        if out.len() >= MAX_ADAPTERS {
            break;
        }
        let name = sanitize_label(&unsafe { pwstr_lossy(a.FriendlyName) });
        let description = sanitize_label(&unsafe { pwstr_lossy(a.Description) });
        let adapter_id = parse_adapter_guid(&unsafe { pstr_lossy(a.AdapterName) });

        let mut addrs = Vec::new();
        let mut u = a.FirstUnicastAddress;
        while let Some(ua) = unsafe { u.as_ref() } {
            if addrs.len() >= MAX_ADDRS_PER_ADAPTER {
                break;
            }
            if let Some(ip) = unsafe { sockaddr_to_ip(&ua.Address) } {
                addrs.push((address_rank(ua.DadState, ua.SuffixOrigin), ip));
            }
            u = ua.Next;
        }
        // Best address first (stable sort keeps the OS order within a rank).
        addrs.sort_by_key(|(rank, _)| *rank);
        let addrs = addrs.into_iter().map(|(_, ip)| ip).collect();

        let mut gateways = Vec::new();
        let mut g = a.FirstGatewayAddress;
        while let Some(ga) = unsafe { g.as_ref() } {
            if gateways.len() >= MAX_ADDRS_PER_ADAPTER {
                break;
            }
            if let Some(ip) = unsafe { sockaddr_to_ip(&ga.Address) } {
                gateways.push(ip);
            }
            g = ga.Next;
        }

        let mut dns = Vec::new();
        let mut d = a.FirstDnsServerAddress;
        while let Some(da) = unsafe { d.as_ref() } {
            if dns.len() >= MAX_ADDRS_PER_ADAPTER {
                break;
            }
            if let Some(ip) = unsafe { sockaddr_to_ip(&da.Address) } {
                dns.push(ip);
            }
            d = da.Next;
        }

        out.push(Interface {
            kind: classify(a.IfType, &description),
            name,
            description,
            up: a.OperStatus == IfOperStatusUp,
            addrs,
            gateways,
            adapter_id,
            dns: dns_servers(dns),
        });
        p = a.Next;
    }
    out
}

/// How good an address is as a link's source address (lower is better):
/// 0. in use and stable (IPv4, or a stable IPv6 address);
/// 1. in use but temporary (an IPv6 privacy address: Windows replaces it about daily);
/// 2. anything else (being phased out, or still being checked for duplicates).
///
/// Preferring the stable one means a link's address doesn't change every time Windows rotates
/// its temporary IPv6 addresses.
fn address_rank(dad: NL_DAD_STATE, suffix: NL_SUFFIX_ORIGIN) -> u8 {
    match (dad == IpDadStatePreferred, suffix == IpSuffixOriginRandom) {
        (true, false) => 0,
        (true, true) => 1,
        (false, _) => 2,
    }
}

/// Longest adapter label we will read (UTF-16 units); real ones are < 256.
const MAX_LABEL_UNITS: usize = 1024;

/// Read a NUL-terminated UTF-16 string, bounded, replacing invalid UTF-16 with U+FFFD.
///
/// # Safety
/// `p` must be null or point to a NUL-terminated UTF-16 string from the adapter list.
unsafe fn pwstr_lossy(p: PWSTR) -> String {
    let raw = p.0.cast_const();
    if raw.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: the string is NUL-terminated (contract); we stop at NUL or the cap.
    while len < MAX_LABEL_UNITS && unsafe { raw.add(len).read_unaligned() } != 0 {
        len += 1;
    }
    let units: Vec<u16> = (0..len).map(|i| unsafe { raw.add(i).read_unaligned() }).collect();
    String::from_utf16_lossy(&units)
}

/// Longest adapter id we will read (bytes); a GUID in braces is 38.
const MAX_ID_BYTES: usize = 64;

/// Read a NUL-terminated byte string, bounded, replacing invalid UTF-8 with U+FFFD.
///
/// # Safety
/// `p` must be null or point to a NUL-terminated byte string from the adapter list.
unsafe fn pstr_lossy(p: PSTR) -> String {
    let raw = p.0.cast_const();
    if raw.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: the string is NUL-terminated (contract); we stop at NUL or the cap.
    while len < MAX_ID_BYTES && unsafe { raw.add(len).read() } != 0 {
        len += 1;
    }
    // SAFETY: the first `len` bytes were just read above, so they are valid to read.
    let bytes = unsafe { std::slice::from_raw_parts(raw, len) };
    String::from_utf8_lossy(bytes).into_owned()
}

/// # Safety
/// `sa.lpSockaddr` must be null or point to a sockaddr of at least `sa.iSockaddrLength` bytes.
unsafe fn sockaddr_to_ip(sa: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let raw = sa.lpSockaddr.cast_const();
    if raw.is_null() {
        return None;
    }
    let len = usize::try_from(sa.iSockaddrLength).ok()?;
    if len < size_of::<ADDRESS_FAMILY>() {
        return None;
    }
    // SAFETY: non-null and at least 2 bytes long (checked above). Unaligned reads make no
    // assumption about the pointer's alignment.
    let family = unsafe { raw.cast::<ADDRESS_FAMILY>().read_unaligned() };

    if family == AF_INET && len >= size_of::<SOCKADDR_IN>() {
        // SAFETY: family and length say this is a SOCKADDR_IN.
        let sin = unsafe { raw.cast::<SOCKADDR_IN>().read_unaligned() };
        // SAFETY: every variant of the IN_ADDR union is plain bytes; S_un_b is always valid.
        let b = unsafe { sin.sin_addr.S_un.S_un_b };
        Some(IpAddr::V4(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4)))
    } else if family == AF_INET6 && len >= size_of::<SOCKADDR_IN6>() {
        // SAFETY: family and length say this is a SOCKADDR_IN6.
        let sin6 = unsafe { raw.cast::<SOCKADDR_IN6>().read_unaligned() };
        // SAFETY: every variant of the IN6_ADDR union is plain bytes.
        let b = unsafe { sin6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(b)))
    } else {
        None
    }
}
