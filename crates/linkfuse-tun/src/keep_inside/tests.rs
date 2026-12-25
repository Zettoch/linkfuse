use super::*;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

const HOME: u64 = 11;
const PHONE: u64 = 22;
/// An adapter that LinkFuse doesn't use.
const OTHER: u64 = 33;
const DNS_SERVICE: &str = r"C:\Windows\System32\svchost.exe";
const CHROME: &str = r"C:\Chrome\chrome.exe";
const OWN: &str = r"C:\Program Files\LinkFuse\linkfuse-gui.exe";
const VPN: &str = r"C:\VPN\vpn.exe";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    Tcp,
    Udp,
    Icmp,
}

fn net(text: &str) -> (IpAddr, u8) {
    let (ip, prefix) = text.split_once('/').expect("a network");
    (ip.parse().expect("ip"), prefix.parse().expect("prefix"))
}

fn link(name: &str, luid: u64, networks: &[&str]) -> LinkRule {
    LinkRule { name: name.into(), luid, networks: networks.iter().map(|n| net(n)).collect() }
}

fn rules() -> Rules {
    Rules {
        links: vec![link("Ethernet 2", HOME, &["192.168.100.0/24"]), link("Ethernet 3", PHONE, &[])],
        v6: true,
        own: vec![OWN.into()],
        outside: vec![VPN.into()],
        dns_service: DNS_SERVICE.into(),
    }
}

/// Whether Windows would let a new connection through these filters: a matching permit wins (it
/// has the higher weight), then a matching block. What nothing matches goes through.
fn passes(filters: &[Filter], program: &str, on: u64, to: &str, proto: Proto) -> bool {
    let to: SocketAddr = to.parse().expect("address");
    let matches = |f: &&Filter| {
        // Conditions of one kind: any. A kind that isn't there doesn't matter.
        let kind = |hits: Vec<bool>| hits.is_empty() || hits.contains(&true);
        let pick = |of: &dyn Fn(&Cond) -> Option<bool>| kind(f.conds.iter().filter_map(of).collect());
        f.v6 == to.is_ipv6()
            && pick(&|c| if let Cond::Program(p) = c { Some(p == Path::new(program)) } else { None })
            && pick(&|c| if let Cond::Link(l) = c { Some(*l == on) } else { None })
            && pick(&|c| match c {
                Cond::Net(n, prefix) => Some(linkfuse_core::iface::network_of(to.ip(), *prefix) == Some((*n, *prefix))),
                _ => None,
            })
            && pick(&|c| match c {
                Cond::Tcp => Some(proto == Proto::Tcp),
                Cond::Udp => Some(proto == Proto::Udp),
                _ => None,
            })
            && pick(&|c| if let Cond::RemotePort(p) = c { Some(*p == to.port()) } else { None })
    };
    let hit: Vec<&Filter> = filters.iter().filter(matches).collect();
    hit.iter().any(|f| !f.block) || hit.is_empty()
}

const WEB: [&str; 2] = ["8.8.8.8:443", "[2001:4860:4860::8888]:443"];

#[test]
fn a_program_on_a_link_is_refused() {
    let f = filters(&rules());
    for to in WEB {
        for proto in [Proto::Tcp, Proto::Udp] {
            assert!(!passes(&f, CHROME, HOME, to, proto), "{to} {proto:?} home");
            assert!(!passes(&f, CHROME, PHONE, to, proto), "{to} {proto:?} phone");
            assert!(passes(&f, CHROME, OTHER, to, proto), "{to} {proto:?} an adapter that isn't a link");
        }
    }
}

#[test]
fn ping_is_left_alone() {
    let f = filters(&rules());
    for to in WEB {
        assert!(passes(&f, CHROME, PHONE, to, Proto::Icmp), "{to}");
    }
}

#[test]
fn linkfuse_itself_and_listed_programs_pass() {
    let f = filters(&rules());
    for to in WEB {
        for program in [OWN, VPN] {
            assert!(passes(&f, program, PHONE, to, Proto::Udp), "{program} {to}");
        }
    }
    // An empty list is no rule at all: one without a condition would let everything through.
    let f = filters(&Rules { own: vec![], outside: vec![], ..rules() });
    assert!(f.iter().all(|f| !f.conds.is_empty()));
    assert!(!passes(&f, VPN, PHONE, WEB[0], Proto::Udp));
}

#[test]
fn the_local_network_passes() {
    let f = filters(&rules());
    let local = [
        "192.168.100.1:80",
        "10.0.0.5:445",
        "100.64.1.1:53",
        "169.254.1.1:80",
        "224.0.0.251:5353",
        "255.255.255.255:67",
        "[fe80::1]:80",
        "[fd00::1]:80",
        "[ff02::fb]:5353",
    ];
    for to in local {
        assert!(passes(&f, CHROME, PHONE, to, Proto::Udp), "{to}");
    }
}

#[test]
fn a_links_own_public_network_passes_on_that_link_only() {
    let mut r = rules();
    r.links[0].networks = vec![net("203.0.113.0/24"), net("2001:db8:1:2::/64")];
    let f = filters(&r);
    for to in ["203.0.113.7:445", "[2001:db8:1:2::7]:445"] {
        assert!(passes(&f, CHROME, HOME, to, Proto::Tcp), "{to}");
        assert!(!passes(&f, CHROME, PHONE, to, Proto::Tcp), "{to}");
    }
}

#[test]
fn a_far_too_wide_network_lets_nothing_through() {
    for wide in ["0.0.0.0/0", "128.0.0.0/1", "8.0.0.0/15", "::/0", "2000::/3", "2001:4860::/47"] {
        let mut r = rules();
        r.links[0].networks = vec![net(wide)];
        let f = filters(&r);
        for to in ["8.8.8.8:443", "142.251.1.1:443", WEB[1]] {
            assert!(!passes(&f, CHROME, HOME, to, Proto::Tcp), "{wide} {to}");
        }
    }
}

#[test]
fn only_windows_dns_service_may_ask_port_53() {
    let f = filters(&rules());
    for proto in [Proto::Udp, Proto::Tcp] {
        for to in ["8.8.8.8:53", "[2001:4860:4860::8888]:53"] {
            assert!(passes(&f, DNS_SERVICE, HOME, to, proto), "{to}");
            assert!(!passes(&f, CHROME, HOME, to, proto), "{to}");
        }
        assert!(!passes(&f, DNS_SERVICE, HOME, WEB[0], proto));
    }
}

#[test]
fn ipv6_pass_has_no_ipv6_filter() {
    let f = filters(&Rules { v6: false, ..rules() });
    assert!(f.iter().all(|f| !f.v6));
    assert!(!passes(&f, CHROME, HOME, WEB[0], Proto::Tcp));
    assert!(passes(&f, CHROME, HOME, WEB[1], Proto::Tcp));
}

/// What a made-up Windows does and was asked.
#[derive(Debug, Default)]
struct Pc {
    log: Vec<String>,
    refuses: bool,
    lost: bool,
    blocks_us: bool,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Pc>>);

impl Fake {
    fn pc(&self) -> MutexGuard<'_, Pc> {
        self.0.lock().expect("lock")
    }
    /// What was asked since the last call.
    fn took(&self) -> Vec<String> {
        std::mem::take(&mut self.pc().log)
    }
}

impl Backend for Fake {
    fn apply(&mut self, filters: &[Filter]) -> io::Result<()> {
        let blocked: Vec<&str> = filters.iter().filter(|f| f.block && !f.v6).map(|f| f.name.as_str()).collect();
        let mut pc = self.pc();
        pc.log.push(format!("apply {}", blocked.join(", ")));
        if pc.refuses {
            return Err(io::Error::other("access denied"));
        }
        pc.lost = false;
        Ok(())
    }
    fn clear(&mut self) {
        self.pc().log.push("clear".into());
    }
    fn alive(&mut self) -> bool {
        !self.pc().lost
    }
    fn blocks_us(&mut self, from: Ipv4Addr) -> bool {
        assert!(!from.is_unspecified());
        self.pc().blocks_us
    }
}

fn keeper(pc: &Fake, choice: Choice) -> KeepInside {
    KeepInside::new(Box::new(pc.clone()), vec![OWN.into()], true, choice)
}

fn on(outside: &[&Path]) -> Choice {
    Choice { on: true, outside: outside.iter().map(|p| p.to_path_buf()).collect() }
}

fn home() -> (LinkRule, Option<Ipv4Addr>) {
    (link("Ethernet 2", HOME, &["192.168.100.0/24"]), Some(Ipv4Addr::new(192, 168, 100, 7)))
}

fn phone() -> (LinkRule, Option<Ipv4Addr>) {
    (link("Ethernet 3", PHONE, &[]), Some(Ipv4Addr::new(10, 1, 2, 3)))
}

const S: Duration = Duration::from_secs(1);

#[test]
fn a_link_that_comes_or_goes_changes_the_filters() {
    let (pc, t) = (Fake::default(), Instant::now());
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![home()], t);
    assert_eq!(pc.took(), ["apply Ethernet 2"]);
    k.check(vec![home(), phone()], t + S);
    assert_eq!(pc.took(), ["apply Ethernet 2, Ethernet 3"]);
    k.check(vec![home()], t + 2 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2"]);
    assert_eq!(k.notice().get(), None);
}

#[test]
fn nothing_new_applies_nothing() {
    let (pc, t) = (Fake::default(), Instant::now());
    let mut k = keeper(&pc, on(&[]));
    for i in 0..30 {
        k.check(vec![home(), phone()], t + i * S);
    }
    assert_eq!(pc.took().len(), 1);
    // The order in which the links are found doesn't matter.
    k.check(vec![phone(), home()], t + 30 * S);
    assert_eq!(pc.took(), [""; 0]);
}

#[test]
fn no_links_or_switched_off_means_no_filters() {
    let (pc, t) = (Fake::default(), Instant::now());
    let mut k = keeper(&pc, Choice { on: false, outside: vec!["C:\\none.exe".into()] });
    k.check(vec![home()], t);
    assert_eq!(pc.took(), [""; 0]);
    assert_eq!(k.notice().get(), None, "the list doesn't matter while it is off");
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![], t);
    assert_eq!(pc.took(), [""; 0]);
    k.check(vec![home()], t + S);
    k.check(vec![], t + 2 * S);
    k.check(vec![], t + 3 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2", "clear"]);
}

#[test]
fn a_changed_choice_applies_at_once() {
    let (pc, t) = (Fake::default(), Instant::now());
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![home()], t);
    k.set_choice(Choice { on: false, outside: vec![] }, t);
    k.set_choice(on(&[]), t);
    // This test program exists.
    k.set_choice(on(&[&std::env::current_exe().expect("exe")]), t);
    assert_eq!(pc.took(), ["apply Ethernet 2", "clear", "apply Ethernet 2", "apply Ethernet 2"]);
}

#[test]
fn a_refused_filter_is_told_and_tried_again_after_a_minute() {
    let (pc, t) = (Fake::default(), Instant::now());
    pc.pc().refuses = true;
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![home()], t);
    assert_eq!(k.notice().get().as_deref(), Some(REFUSED_TEXT));
    pc.pc().refuses = false;
    k.check(vec![home()], t + 59 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2"]);
    k.check(vec![home()], t + 60 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2"]);
    assert_eq!(k.notice().get(), None);
}

#[test]
fn lost_filters_come_back() {
    let (pc, t) = (Fake::default(), Instant::now());
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![home()], t);
    pc.pc().lost = true;
    k.check(vec![home()], t + 9 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2"]);
    k.check(vec![home()], t + 10 * S);
    assert_eq!(pc.took(), ["clear", "apply Ethernet 2"]);
    // Also when a change finds out first, and Windows is not ready yet.
    {
        let mut pc = pc.pc();
        (pc.lost, pc.refuses) = (true, true);
    }
    k.check(vec![home(), phone()], t + 11 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2, Ethernet 3", "clear"]);
    pc.pc().refuses = false;
    k.check(vec![home(), phone()], t + 71 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2, Ethernet 3"]);
}

#[test]
fn filters_that_block_linkfuse_go_at_once() {
    let (pc, t) = (Fake::default(), Instant::now());
    pc.pc().blocks_us = true;
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![home()], t);
    assert_eq!(pc.took(), ["apply Ethernet 2", "clear"]);
    assert_eq!(k.notice().get().as_deref(), Some(BLOCKED_US_TEXT));
    k.check(vec![home()], t + 59 * S);
    assert_eq!(pc.took(), [""; 0]);
    pc.pc().blocks_us = false;
    k.check(vec![home()], t + 60 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2"]);
    assert_eq!(k.notice().get(), None);
}

#[test]
fn a_program_that_is_not_there_is_named() {
    let dir = std::env::temp_dir().join(format!("linkfuse-keep-inside-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("folder");
    let vpn = dir.join("vpn.exe");
    let (pc, t) = (Fake::default(), Instant::now());
    let mut k = keeper(&pc, on(&[&vpn]));
    k.check(vec![home()], t);
    let text = k.notice().get().expect("a notice");
    assert_eq!(text, format!("Not found, so not let around LinkFuse: {}.", vpn.display()));
    assert_eq!(pc.took(), ["apply Ethernet 2"], "the filter works without it");
    std::fs::write(&vpn, b"x").expect("file");
    k.check(vec![home()], t + 10 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2"], "now with it");
    assert_eq!(k.notice().get(), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn after_close_nothing_is_added() {
    let (pc, t) = (Fake::default(), Instant::now());
    let mut k = keeper(&pc, on(&[Path::new(r"C:\none.exe")]));
    k.check(vec![home()], t);
    k.close();
    assert_eq!(pc.took(), ["apply Ethernet 2", "clear"]);
    assert_eq!(k.notice().get(), None);
    k.check(vec![home(), phone()], t + 100 * S);
    k.set_choice(on(&[]), t + 100 * S);
    k.close();
    assert_eq!(pc.took(), [""; 0]);
}

#[test]
fn linkfuses_own_programs_are_those_next_to_it() {
    let dir = std::env::temp_dir().join(format!("linkfuse-own-programs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("folder");
    let (gui, cli) = (dir.join("linkfuse-gui.exe"), dir.join("linkfuse.exe"));
    std::fs::write(&gui, b"x").expect("file");
    assert_eq!(own_programs(&gui), std::slice::from_ref(&gui));
    std::fs::write(&cli, b"x").expect("file");
    std::fs::write(dir.join("other.exe"), b"x").expect("file");
    assert_eq!(own_programs(&gui), [gui.clone(), cli.clone()]);
    assert_eq!(own_programs(&cli), [cli, gui]);
    let _ = std::fs::remove_dir_all(&dir);
}
