//! Which IPv4 address the LinkFuse adapter gets.
//!
//! Other programs with a virtual adapter use the same default (Clash takes 198.18.0.1 too).
//! `tun-rs` ignores Windows' answer that an address already exists, so the adapter could stay
//! without one and nobody would know. So LinkFuse looks first, and takes a free range if the user
//! kept the default.

use crate::flows::in_net;
use crate::{ADAPTER_NAME, SystemError};
use linkfuse_core::config::SystemConfig;
use linkfuse_core::iface::Interface;
use std::net::{IpAddr, Ipv4Addr};

/// The address to use, and the adapter in the way if it isn't the one from the settings.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Chosen {
    pub(crate) address: Ipv4Addr,
    pub(crate) instead_of: Option<String>,
}

/// Picks the address from the settings, unless an adapter that is up already uses its range. The
/// default then moves to the first free 198.19.x.1. An address the user chose is never changed:
/// if another adapter has the same one, that is an error.
pub(crate) fn choose(sys: &SystemConfig, adapters: &[Interface]) -> Result<Chosen, SystemError> {
    let taken: Vec<(Ipv4Addr, &str)> = adapters
        .iter()
        .filter(|i| i.up && !i.name.eq_ignore_ascii_case(ADAPTER_NAME))
        .flat_map(|i| i.addrs.iter().map(move |a| (a, i.name.as_str())))
        .filter_map(|(a, name)| match a {
            IpAddr::V4(v4) => Some((*v4, name)),
            IpAddr::V6(_) => None,
        })
        .collect();
    let user = |net, prefix| taken.iter().find(|(a, _)| in_net(*a, net, prefix)).map(|(a, name)| format!("{name} ({a})"));
    let default = SystemConfig::default();
    let kept_default = (sys.address, sys.prefix_len) == (default.address, default.prefix_len);
    // A range the user chose may hold other addresses, as before. Only the same one can't work.
    let Some(other) = user(sys.address, if kept_default { sys.prefix_len } else { 32 }) else {
        return Ok(Chosen { address: sys.address, instead_of: None });
    };
    // Not in 198.18.x.x: programs that use it often hand out names' addresses from all of it.
    let free = (0..=u8::MAX).map(|n| Ipv4Addr::new(198, 19, n, 1)).find(|a| user(*a, 24).is_none());
    match free {
        Some(address) if kept_default => Ok(Chosen { address, instead_of: Some(other) }),
        _ => Err(SystemError::AddressClash(format!("{}/{}", sys.address, sys.prefix_len), other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linkfuse_core::LinkKind;

    fn adapter(name: &str, addr: &str) -> Interface {
        Interface {
            name: name.into(),
            description: String::new(),
            kind: LinkKind::Virtual,
            up: true,
            addrs: vec![addr.parse().expect("ip")],
            gateways: Vec::new(),
            adapter_id: None,
            dns: Vec::new(),
            networks: Vec::new(),
        }
    }

    fn sys(address: &str, prefix_len: u8) -> SystemConfig {
        SystemConfig { address: address.parse().expect("ip"), prefix_len, ..SystemConfig::default() }
    }

    fn chosen(address: &str, instead_of: Option<&str>) -> Chosen {
        Chosen { address: address.parse().expect("ip"), instead_of: instead_of.map(Into::into) }
    }

    #[test]
    fn the_default_stays_while_nobody_uses_it() {
        let mut off = adapter("Clash", "198.18.0.1");
        off.up = false;
        let others = [adapter("Wi-Fi", "192.168.1.5"), adapter("LinkFuse", "198.18.0.1"), adapter("v6", "fd00::1"), off];
        assert_eq!(choose(&SystemConfig::default(), &others).expect("free"), chosen("198.18.0.1", None));
        // Next to its /30.
        let near = [adapter("x", "198.18.0.5")];
        assert_eq!(choose(&SystemConfig::default(), &near).expect("free"), chosen("198.18.0.1", None));
    }

    #[test]
    fn the_default_moves_to_a_free_range() {
        let mut others = vec![adapter("Clash", "198.18.0.1")];
        let clash = Some("Clash (198.18.0.1)");
        assert_eq!(choose(&SystemConfig::default(), &others).expect("moved"), chosen("198.19.0.1", clash));
        others.push(adapter("y", "198.19.0.77"));
        assert_eq!(choose(&SystemConfig::default(), &others).expect("moved"), chosen("198.19.1.1", clash));
        // The tunnel's DNS address counts too.
        let dns = [adapter("z", "198.18.0.2")];
        assert_eq!(choose(&SystemConfig::default(), &dns).expect("moved"), chosen("198.19.0.1", Some("z (198.18.0.2)")));
    }

    #[test]
    fn an_address_the_user_chose_is_kept_or_refused() {
        let others = [adapter("vpn", "10.77.0.1")];
        let err = choose(&sys("10.77.0.1", 24), &others).expect_err("the same address");
        assert!(err.to_string().contains("vpn (10.77.0.1)"), "{err}");
        assert_eq!(choose(&sys("10.77.0.9", 24), &others).expect("its own"), chosen("10.77.0.9", None));
    }
}
