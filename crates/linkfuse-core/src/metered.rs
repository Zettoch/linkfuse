//! Which connections should get a daily data cap: the ones Windows marks as metered, and phone
//! USB tethering. This only suggests; it never sets a cap.

use crate::iface::Interface;
use std::collections::HashMap;

/// What Windows says a connection costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Cost {
    /// Data is limited or paid for (Windows' *Metered connection* switch, or a mobile plan).
    pub metered: bool,
    /// The connection is roaming (mobile broadband).
    pub roaming: bool,
    /// The data plan's limit has been passed.
    pub over_limit: bool,
}

/// Why a cap is suggested for an adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapReason {
    /// Windows marks the connection as metered.
    Metered,
    /// The adapter looks like a phone's USB tethering.
    Phone,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Windows returned an error: {0}")]
    Windows(String),
}

/// The adapters that should get a daily data cap, by adapter name, in input order. Only usable
/// adapters count. Windows' metered flag wins over the phone rule; an adapter without an id gets
/// the phone rule only. `costs` is keyed by adapter id (see [`costs`]).
///
/// This does not look at caps: the caller drops adapters that already have one.
pub fn suggestions(ifaces: &[Interface], costs: &HashMap<String, Cost>) -> Vec<(String, CapReason)> {
    ifaces
        .iter()
        .filter(|i| i.is_usable())
        .filter_map(|i| reason(i, costs).map(|r| (i.name.clone(), r)))
        .collect()
}

/// Why one adapter should get a cap, if it should. Does not check whether it is usable.
pub fn reason(i: &Interface, costs: &HashMap<String, Cost>) -> Option<CapReason> {
    let metered = i.adapter_id.as_ref().and_then(|id| costs.get(id)).is_some_and(|c| c.metered);
    if metered {
        Some(CapReason::Metered)
    } else if i.is_phone_tethering() {
        Some(CapReason::Phone)
    } else {
        None
    }
}

/// Most connection profiles read from Windows. There are rarely more than a few.
#[cfg(windows)]
const MAX_PROFILES: u32 = 64;

/// Ask Windows what each connection costs, keyed by adapter id (uppercase GUID without braces,
/// as in [`Interface::adapter_id`]). Connections without an adapter (for example some VPNs) are
/// skipped.
///
/// This may take a while: call it off the UI thread, and never from the scheduler.
#[cfg(windows)]
pub fn costs() -> Result<HashMap<String, Cost>, Error> {
    use windows::Networking::Connectivity::NetworkInformation;

    let err = |e: windows::core::Error| Error::Windows(e.to_string());
    let profiles = NetworkInformation::GetConnectionProfiles().map_err(err)?;
    let count = profiles.Size().map_err(err)?.min(MAX_PROFILES);
    let mut out: HashMap<String, Cost> = HashMap::new();
    for n in 0..count {
        let Ok(profile) = profiles.GetAt(n) else { continue };
        let Ok(adapter) = profile.NetworkAdapter() else { continue };
        let Ok(guid) = adapter.NetworkAdapterId() else { continue };
        let Ok(cost) = profile.GetConnectionCost() else { continue };
        let (Ok(kind), Ok(roaming), Ok(over)) = (cost.NetworkCostType(), cost.Roaming(), cost.OverDataLimit())
        else {
            continue;
        };
        let cost = cost_from(kind, roaming, over);
        // If an adapter appears twice, metered wins.
        out.entry(guid_text(guid)).and_modify(|c| if !c.metered { *c = cost }).or_insert(cost);
    }
    Ok(out)
}

/// Not on Windows: nothing is known, so nothing is metered.
#[cfg(not(windows))]
pub fn costs() -> Result<HashMap<String, Cost>, Error> {
    Ok(HashMap::new())
}

/// Turn Windows' cost type into a [`Cost`]. Fixed and Variable plans are metered.
#[cfg(windows)]
fn cost_from(kind: windows::Networking::Connectivity::NetworkCostType, roaming: bool, over_limit: bool) -> Cost {
    use windows::Networking::Connectivity::NetworkCostType;
    Cost { metered: kind == NetworkCostType::Fixed || kind == NetworkCostType::Variable, roaming, over_limit }
}

/// A GUID as uppercase text without braces, e.g. "4D36E972-E325-11CE-BFC1-08002BE10318".
#[cfg(windows)]
fn guid_text(g: windows::core::GUID) -> String {
    let d = g.data4;
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iface::LinkKind;

    fn iface(name: &str, description: &str, kind: LinkKind, id: Option<&str>) -> Interface {
        Interface {
            name: name.into(),
            description: description.into(),
            kind,
            up: true,
            addrs: vec!["192.168.1.20".parse().expect("ip")],
            gateways: vec!["192.168.1.1".parse().expect("ip")],
            adapter_id: id.map(str::to_string),
            dns: Vec::new(),
            networks: Vec::new(),
        }
    }

    const PHONE: &str = "Remote NDIS based Internet Sharing Device";
    const ID_A: &str = "11111111-2222-3333-4444-555555555555";
    const ID_B: &str = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";

    fn metered(ids: &[&str]) -> HashMap<String, Cost> {
        ids.iter().map(|id| (id.to_string(), Cost { metered: true, ..Cost::default() })).collect()
    }

    #[test]
    fn metered_beats_phone() {
        let ifs = [iface("Ethernet 3", PHONE, LinkKind::Usb, Some(ID_A))];
        assert_eq!(suggestions(&ifs, &metered(&[ID_A])), vec![("Ethernet 3".into(), CapReason::Metered)]);
        assert_eq!(suggestions(&ifs, &HashMap::new()), vec![("Ethernet 3".into(), CapReason::Phone)]);
    }

    #[test]
    fn usb_ethernet_that_is_not_metered_gets_nothing() {
        let ifs = [iface("Ethernet 2", "ASIX USB to Gigabit Ethernet Family Adapter", LinkKind::Usb, Some(ID_A))];
        let mut costs = HashMap::new();
        costs.insert(ID_A.to_string(), Cost::default());
        assert!(suggestions(&ifs, &costs).is_empty());
    }

    #[test]
    fn phone_without_adapter_id_gets_the_phone_rule() {
        let ifs = [iface("Ethernet 3", PHONE, LinkKind::Usb, None)];
        assert_eq!(suggestions(&ifs, &metered(&[ID_A])), vec![("Ethernet 3".into(), CapReason::Phone)]);
    }

    #[test]
    fn down_or_virtual_adapters_are_skipped() {
        let mut down = iface("Wi-Fi", "Intel Wi-Fi", LinkKind::Wifi, Some(ID_A));
        down.up = false;
        let virt = iface("vEthernet", "Hyper-V Virtual Ethernet Adapter", LinkKind::Virtual, Some(ID_B));
        assert!(suggestions(&[down, virt], &metered(&[ID_A, ID_B])).is_empty());
    }

    #[test]
    fn order_follows_the_input() {
        let ifs = [
            iface("Wi-Fi", "Intel Wi-Fi", LinkKind::Wifi, Some(ID_B)),
            iface("Ethernet", "Realtek PCIe GbE", LinkKind::Ethernet, None),
            iface("Ethernet 3", PHONE, LinkKind::Usb, Some(ID_A)),
        ];
        assert_eq!(
            suggestions(&ifs, &metered(&[ID_A, ID_B])),
            vec![("Wi-Fi".into(), CapReason::Metered), ("Ethernet 3".into(), CapReason::Metered)]
        );
    }

    #[test]
    fn two_adapters_with_the_same_id_are_both_suggested() {
        let ifs = [
            iface("Wi-Fi", "Intel Wi-Fi", LinkKind::Wifi, Some(ID_A)),
            iface("Wi-Fi 2", "Intel Wi-Fi", LinkKind::Wifi, Some(ID_A)),
        ];
        assert_eq!(
            suggestions(&ifs, &metered(&[ID_A])),
            vec![("Wi-Fi".into(), CapReason::Metered), ("Wi-Fi 2".into(), CapReason::Metered)]
        );
    }

    #[test]
    fn metered_phone_that_is_down_is_skipped() {
        let mut phone = iface("Ethernet 3", PHONE, LinkKind::Usb, Some(ID_A));
        phone.up = false;
        assert!(suggestions(&[phone.clone()], &metered(&[ID_A])).is_empty());
        // Up, but nothing that can reach the internet.
        phone.up = true;
        phone.gateways.clear();
        assert!(suggestions(&[phone], &metered(&[ID_A])).is_empty());
    }

    #[test]
    fn reason_for_an_id_that_is_not_in_the_map() {
        let costs = metered(&[ID_B]);
        let phone = iface("Ethernet 3", PHONE, LinkKind::Usb, Some(ID_A));
        let plain = iface("Ethernet", "Realtek PCIe GbE", LinkKind::Ethernet, Some(ID_A));
        assert_eq!(reason(&phone, &costs), Some(CapReason::Phone));
        assert_eq!(reason(&plain, &costs), None);
        assert_eq!(reason(&plain, &HashMap::new()), None);
    }

    #[test]
    fn reason_does_not_check_usable() {
        let mut down = iface("Wi-Fi", "Intel Wi-Fi", LinkKind::Wifi, Some(ID_A));
        down.up = false;
        assert_eq!(reason(&down, &metered(&[ID_A])), Some(CapReason::Metered));
    }

    #[test]
    fn roaming_or_over_limit_alone_is_not_metered() {
        let ifs = [iface("Wi-Fi", "Intel Wi-Fi", LinkKind::Wifi, Some(ID_A))];
        let mut costs = HashMap::new();
        costs.insert(ID_A.to_string(), Cost { metered: false, roaming: true, over_limit: true });
        assert!(suggestions(&ifs, &costs).is_empty());
    }

    #[test]
    fn phone_that_windows_says_is_not_metered_still_gets_the_phone_rule() {
        let ifs = [iface("Ethernet 3", PHONE, LinkKind::Usb, Some(ID_A))];
        let mut costs = HashMap::new();
        costs.insert(ID_A.to_string(), Cost::default());
        assert_eq!(suggestions(&ifs, &costs), vec![("Ethernet 3".into(), CapReason::Phone)]);
    }

    #[test]
    fn no_adapters_no_suggestions() {
        assert!(suggestions(&[], &metered(&[ID_A])).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn cost_type_decides_metered() {
        use windows::Networking::Connectivity::NetworkCostType as T;
        assert!(cost_from(T::Fixed, false, false).metered);
        assert!(cost_from(T::Variable, false, false).metered);
        assert!(!cost_from(T::Unknown, false, false).metered);
        assert!(!cost_from(T::Unrestricted, false, false).metered);
        assert_eq!(cost_from(T::Unrestricted, true, true), Cost { metered: false, roaming: true, over_limit: true });
    }

    #[cfg(windows)]
    #[test]
    fn guid_text_matches_parse_adapter_guid() {
        let g = windows::core::GUID::from_values(0x4d36e972, 0xe325, 0x11ce, [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18]);
        let text = guid_text(g);
        assert_eq!(text, "4D36E972-E325-11CE-BFC1-08002BE10318");
        assert_eq!(crate::iface::parse_adapter_guid("{4d36e972-e325-11ce-bfc1-08002be10318}"), Some(text));
        // Leading zeros are kept.
        let small = windows::core::GUID::from_values(1, 2, 3, [0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(guid_text(small), "00000001-0002-0003-0001-020304050607");
    }

    /// Asks this PC's Windows. Run with `--ignored real_costs_query --nocapture`.
    #[test]
    #[ignore]
    fn real_costs_query() {
        let start = std::time::Instant::now();
        let costs = costs().expect("costs");
        let elapsed = start.elapsed();
        let mut ids: Vec<_> = costs.iter().collect();
        ids.sort_by_key(|(id, _)| *id);
        for (id, cost) in ids {
            println!("{id}  {cost:?}");
        }
        println!("{} adapter(s) in {elapsed:?}", costs.len());
    }
}
