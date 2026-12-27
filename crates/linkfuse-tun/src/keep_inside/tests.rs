use super::*;
use std::cell::RefCell;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::ThreadId;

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
    LinkRule { name: name.into(), luid, networks: networks.iter().map(|n| net(n)).collect(), dns: Vec::new() }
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
fn windows_may_ask_a_links_own_dns_servers_encrypted() {
    let mut r = rules();
    r.links[0].dns = ["1.1.1.1", "2606:4700:4700::1111"].map(|a| a.parse().expect("ip")).to_vec();
    let f = filters(&r);
    for to in ["1.1.1.1:443", "1.1.1.1:853", "[2606:4700:4700::1111]:443"] {
        assert!(passes(&f, DNS_SERVICE, HOME, to, Proto::Tcp), "{to}");
        assert!(!passes(&f, DNS_SERVICE, PHONE, to, Proto::Tcp), "{to}: another link's server");
        assert!(!passes(&f, CHROME, HOME, to, Proto::Tcp), "{to}: another program");
    }
    assert!(!passes(&f, DNS_SERVICE, HOME, "1.1.1.1:80", Proto::Tcp));
    assert!(!passes(&f, DNS_SERVICE, HOME, "8.8.8.8:443", Proto::Tcp));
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
    /// Whether it has filters now.
    on: bool,
    /// The filters also refuse LinkFuse.
    blocks_us: bool,
    /// Something else refuses the address that LinkFuse tries.
    blocked_elsewhere: bool,
    /// Trying gives no answer.
    unsure: bool,
    /// Programs it can't identify.
    unknown: Vec<PathBuf>,
    /// The start of the addresses that Windows sends directly over the home line.
    direct: Vec<&'static str>,
    /// The threads that looked at a listed program, one entry a look.
    looked_on: Vec<ThreadId>,
    /// How many of those threads have ended.
    ended: Arc<AtomicUsize>,
    /// The next look at a program waits until the other end is dropped.
    hang: Option<Receiver<()>>,
}

/// Counts when it is dropped: kept by a thread, that is when the thread ends.
struct Ends(Arc<AtomicUsize>);

impl Drop for Ends {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

thread_local! {
    static ENDS: RefCell<Option<Ends>> = const { RefCell::new(None) };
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
        (pc.lost, pc.on) = (false, true);
        Ok(())
    }
    fn clear(&mut self) {
        let mut pc = self.pc();
        pc.log.push("clear".into());
        pc.on = false;
    }
    fn alive(&mut self) -> bool {
        !self.pc().lost
    }
    fn probe(&mut self, from: Ipv4Addr) -> Probe {
        assert!(!from.is_unspecified());
        let pc = self.pc();
        if pc.unsure {
            Probe::Unknown
        } else if pc.blocked_elsewhere || pc.blocks_us && pc.on {
            Probe::Refused
        } else {
            Probe::Fine
        }
    }
    fn identify(&self) -> Identify {
        let pc = self.clone();
        Arc::new(move |program| {
            let (ended, hang) = {
                let mut pc = pc.pc();
                pc.looked_on.push(std::thread::current().id());
                (Arc::clone(&pc.ended), pc.hang.take())
            };
            ENDS.with_borrow_mut(|e| _ = e.get_or_insert_with(|| Ends(ended)));
            if let Some(hang) = hang {
                let _ = hang.recv();
            }
            if pc.pc().unknown.iter().any(|p| p == program) { Err(io::Error::other("no id")) } else { Ok(()) }
        })
    }
    fn leaves_from(&mut self, to: Ipv4Addr) -> Option<Ipv4Addr> {
        let direct = self.pc().direct.iter().any(|start| to.to_string().starts_with(start));
        Some(if direct { Ipv4Addr::new(192, 168, 100, 7) } else { Ipv4Addr::new(198, 18, 0, 1) })
    }
}

/// A [`KeepInside`] whose lookups finish at once.
struct Keeper(KeepInside);

impl Keeper {
    fn look_up(&mut self, now: Instant) {
        if let Some(job) = self.0.look_up_due(now) {
            let result = job.run();
            self.0.looked_up(result);
        }
    }
    fn check(&mut self, links: Vec<(LinkRule, Option<Ipv4Addr>)>, now: Instant) {
        self.look_up(now);
        self.0.check(links, now);
    }
    fn set_choice(&mut self, choice: Choice, now: Instant) {
        self.0.choose(choice);
        self.look_up(now);
        self.0.update(now);
    }
}

impl std::ops::Deref for Keeper {
    type Target = KeepInside;
    fn deref(&self) -> &KeepInside {
        &self.0
    }
}

impl std::ops::DerefMut for Keeper {
    fn deref_mut(&mut self) -> &mut KeepInside {
        &mut self.0
    }
}

fn keeper(pc: &Fake, choice: Choice) -> Keeper {
    Keeper(KeepInside::new(Box::new(pc.clone()), vec![OWN.into()], true, choice))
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
fn filters_that_block_linkfuse_go_at_once_and_stay_away() {
    let (pc, t) = (Fake::default(), Instant::now());
    pc.pc().blocks_us = true;
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![home()], t);
    assert_eq!(pc.took(), ["apply Ethernet 2", "clear"]);
    assert_eq!(k.notice().get().as_deref(), Some(BLOCKED_US_TEXT));
    // Trying again would only cut LinkFuse's connections again: not later, not for a new link.
    k.check(vec![home(), phone()], t + 61 * S);
    k.check(vec![], t + 62 * S);
    k.check(vec![home()], t + 200 * S);
    assert_eq!(pc.took(), [""; 0]);
    assert_eq!(k.notice().get().as_deref(), Some(BLOCKED_US_TEXT));
    // Only when the user changes the setting.
    pc.pc().blocks_us = false;
    k.set_choice(on(&[]), t + 201 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2"]);
    assert_eq!(k.notice().get(), None);
}

#[test]
fn a_block_that_is_not_ours_keeps_the_filters() {
    let (pc, t) = (Fake::default(), Instant::now());
    pc.pc().blocked_elsewhere = true;
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![home()], t);
    // Still refused without the filters: it isn't them.
    assert_eq!(pc.took(), ["apply Ethernet 2", "clear", "apply Ethernet 2"]);
    assert_eq!(k.notice().get(), None);
    k.check(vec![home(), phone()], t + S);
    assert_eq!(pc.took(), ["apply Ethernet 2, Ethernet 3"], "known now");
    // A changed setting is tested anew.
    pc.pc().blocked_elsewhere = false;
    pc.pc().blocks_us = true;
    let exe = std::env::current_exe().expect("exe");
    k.set_choice(on(&[&exe]), t + 2 * S);
    assert_eq!(k.notice().get().as_deref(), Some(BLOCKED_US_TEXT));
}

#[test]
fn an_unclear_answer_is_asked_again() {
    let (pc, t) = (Fake::default(), Instant::now());
    pc.pc().unsure = true;
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![home()], t);
    k.check(vec![home()], t + S);
    assert_eq!(pc.took(), ["apply Ethernet 2"]);
    {
        let mut pc = pc.pc();
        (pc.unsure, pc.blocks_us) = (false, true);
    }
    k.check(vec![home()], t + 2 * S);
    assert_eq!(pc.took(), ["clear"]);
    assert_eq!(k.notice().get().as_deref(), Some(BLOCKED_US_TEXT));
}

#[test]
fn a_program_windows_cant_identify_is_left_out_alone() {
    let exe = real_path(&std::env::current_exe().expect("exe")).expect("path");
    let gone = PathBuf::from(r"C:\LinkFuse\linkfuse.exe");
    let (pc, t) = (Fake::default(), Instant::now());
    pc.pc().unknown = vec![exe.clone(), gone.clone()];
    let mut k = Keeper(KeepInside::new(Box::new(pc.clone()), vec![OWN.into(), gone.clone()], true, on(&[&exe])));
    k.check(vec![home()], t);
    assert_eq!(pc.took(), ["apply Ethernet 2"], "the filter works without them");
    let has = |k: &KeepInside, p: &Path| k.applied.iter().any(|f| f.conds.contains(&Cond::Program(p.into())));
    assert!(has(&k, Path::new(OWN)) && !has(&k, &gone) && !has(&k, &exe));
    let text = k.notice().get().expect("a notice");
    assert!(text.contains(&exe.display().to_string()) && !text.contains("linkfuse.exe"), "{text}");
    // The running program is never left out: without it, Windows must refuse all of them.
    pc.pc().unknown = vec![OWN.into()];
    k.check(vec![home()], t + 10 * S);
    assert!(has(&k, Path::new(OWN)) && has(&k, &gone) && has(&k, &exe));
    assert_eq!(k.notice().get(), None);
}

#[test]
fn a_refused_change_is_tried_again_at_once_when_it_differs() {
    let (pc, t) = (Fake::default(), Instant::now());
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![home()], t);
    pc.pc().refuses = true;
    k.check(vec![home(), phone()], t + S);
    k.check(vec![home(), phone()], t + 2 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2", "apply Ethernet 2, Ethernet 3"], "the same again waits");
    assert_eq!(k.notice().get().as_deref(), Some(REFUSED_TEXT));
    k.check(vec![phone()], t + 3 * S);
    assert_eq!(pc.took(), ["apply Ethernet 3"]);
    // Back to what Windows still has: nothing is wrong any more.
    k.check(vec![home()], t + 4 * S);
    assert_eq!(pc.took(), [""; 0]);
    assert_eq!(k.notice().get(), None);
}

#[test]
fn a_slow_lookup_holds_up_nothing() {
    let exe = std::env::current_exe().expect("exe");
    let (pc, t) = (Fake::default(), Instant::now());
    let mut k = keeper(&pc, on(&[&exe])).0;
    let slow = k.look_up_due(t).expect("due");
    assert!(k.look_up_due(t + 100 * S).is_none(), "one at a time");
    // Not known yet which programs to let through: nothing is refused.
    k.check(vec![home()], t);
    assert_eq!(pc.took(), [""; 0]);
    k.looked_up(slow.run());
    k.check(vec![home()], t + S);
    assert_eq!(pc.took(), ["apply Ethernet 2"]);
    // The next lookup hangs: the last result holds, and a change of the list starts its own.
    let hung = k.look_up_due(t + 100 * S).expect("due");
    k.check(vec![home(), phone()], t + 100 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2, Ethernet 3"]);
    k.choose(on(&[]));
    let quick = k.look_up_due(t + 101 * S).expect("due at once");
    k.looked_up(quick.run());
    k.looked_up(hung.run());
    k.update(t + 101 * S);
    assert!(!k.applied.iter().any(|f| f.name.contains("may go around")), "the old answer doesn't count");
    // Closing doesn't wait for a lookup, and its answer changes nothing.
    let late = k.look_up_due(t + 200 * S).expect("due");
    k.close();
    k.looked_up(late.run());
    k.check(vec![home()], t + 201 * S);
    assert_eq!(pc.took(), ["apply Ethernet 2, Ethernet 3", "clear"]);
    assert!(k.look_up_due(t + 300 * S).is_none());
}

/// Waits up to 30 s for `yes`: a busy PC can be slow.
async fn soon(yes: impl Fn() -> bool) -> bool {
    for _ in 0..3000 {
        if yes() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// Whether `n` lookup threads have ended, soon.
async fn ended(pc: &Fake, n: usize) -> bool {
    let count = Arc::clone(&pc.pc().ended);
    soon(|| count.load(Ordering::SeqCst) == n).await
}

/// Sets the choice, and waits for its lookup also when that takes longer than [`LOOK_UP_WAIT`].
async fn choose_and_look(keep: &Arc<Mutex<KeepInside>>, choice: Choice) {
    set_choice(keep, choice).await.expect("no panic");
    assert!(soon(|| !lock(keep).looker.busy.load(Ordering::SeqCst)).await, "the lookup ends");
}

/// A new thread for each look left memory behind in the window's process, every 10 s (0.9.1).
#[tokio::test]
async fn the_lookups_share_one_thread_that_ends_with_the_guard() {
    let exe = std::env::current_exe().expect("exe");
    let pc = Fake::default();
    let keep = Arc::new(Mutex::new(keeper(&pc, on(&[&exe])).0));
    for _ in 0..5 {
        choose_and_look(&keep, on(&[&exe])).await;
    }
    let threads = pc.pc().looked_on.clone();
    assert_eq!(threads.len(), 5);
    assert!(threads.iter().all(|t| *t == threads[0]), "{threads:?}");
    assert_eq!(pc.pc().ended.load(Ordering::SeqCst), 0);
    drop(keep);
    assert!(ended(&pc, 1).await, "the thread goes with the guard");
}

#[tokio::test]
async fn a_lookup_that_hangs_holds_up_only_itself() {
    let exe = std::env::current_exe().expect("exe");
    let pc = Fake::default();
    let (release, hang) = channel();
    pc.pc().hang = Some(hang);
    let keep = Arc::new(Mutex::new(keeper(&pc, on(&[&exe])).0));
    set_choice(&keep, on(&[&exe])).await.expect("no panic");
    assert!(lock(&keep).programs.is_none(), "it still looks");
    for _ in 0..2 {
        choose_and_look(&keep, on(&[&exe])).await;
        assert!(lock(&keep).programs.is_some(), "the next one doesn't wait for it");
    }
    let threads = pc.pc().looked_on.clone();
    assert!(threads.len() == 3 && threads[0] != threads[1] && threads[1] == threads[2], "{threads:?}");
    drop(release);
    assert!(ended(&pc, 1).await, "the thread that hung ends, with its look");
    choose_and_look(&keep, on(&[&exe])).await;
    assert_eq!(pc.pc().looked_on.last(), Some(&threads[1]), "the other one still works");
    drop(keep);
    assert!(ended(&pc, 2).await, "and goes with the guard");
}

#[test]
fn lost_routes_open_the_way_again() {
    let (pc, t) = (Fake::default(), Instant::now());
    let mut k = keeper(&pc, on(&[]));
    k.check(vec![home()], t);
    // One address with a route of its own is not a lost route.
    pc.pc().direct = vec!["1."];
    k.check(vec![home()], t + S);
    assert_eq!((pc.took().len(), k.notice().get()), (1, None));
    // Without LinkFuse's route for the upper or the lower half, Windows sends normal traffic over
    // the link, where the filters would refuse it.
    let upper = ["19", "20"].to_vec();
    let lower = ["1.", "4", "8", "9."].to_vec();
    for (i, half) in (1..).zip([upper, lower]) {
        pc.pc().direct = half;
        let start = t + 100 * i * S;
        k.check(vec![home()], start);
        assert_eq!(pc.took(), ["clear"], "at once");
        // For a moment they are gone at each sleep of the PC, too: that is no news.
        for n in 1..ROUTES_GONE_CHECKS - 1 {
            k.check(vec![home()], start + n * S);
        }
        assert_eq!(k.notice().get(), None);
        k.check(vec![home()], start + ROUTES_GONE_CHECKS * S);
        assert_eq!(k.notice().get().as_deref(), Some(ROUTES_GONE_TEXT));
        assert_eq!(pc.took(), [""; 0]);
        pc.pc().direct.clear();
        k.check(vec![home()], start + 50 * S);
        assert_eq!(pc.took(), ["apply Ethernet 2"]);
        assert_eq!(k.notice().get(), None);
    }
}

#[test]
fn a_path_to_another_computer_is_not_a_real_path() {
    let exe = std::env::current_exe().expect("exe");
    let real = real_path(&exe).expect("path");
    assert!(real.is_file() && !real.to_string_lossy().starts_with(r"\\"), "{real:?}");
    assert_eq!(real_path(&exe.with_file_name("not there.exe")), None);
    assert_eq!(real_path(&std::env::temp_dir()), None, "a folder");
    assert_eq!(local_path(r"\\?\C:\a\b.exe"), Some(r"C:\a\b.exe".into()));
    assert_eq!(local_path(r"\\?\UNC\server\share\b.exe"), None);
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
    assert_eq!(text, format!("Not found on this PC, so not let around LinkFuse: {}.", vpn.display()));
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
    let dir = local_path(&dir.canonicalize().expect("path").to_string_lossy()).expect("local");
    let (gui, cli) = (dir.join("linkfuse-gui.exe"), dir.join("linkfuse.exe"));
    std::fs::write(&gui, b"x").expect("file");
    assert_eq!(own_programs(&gui), std::slice::from_ref(&gui));
    std::fs::write(&cli, b"x").expect("file");
    std::fs::write(dir.join("other.exe"), b"x").expect("file");
    assert_eq!(own_programs(&gui), [gui.clone(), cli.clone()]);
    assert_eq!(own_programs(&cli), [cli.clone(), gui.clone()]);
    // The running program is in it even when its file is gone: Windows then refuses the filters,
    // instead of LinkFuse.
    let renamed = dir.join("renamed.exe");
    assert_eq!(own_programs(&renamed), [renamed, gui, cli]);
    assert_eq!(own_programs(Path::new("")), [PathBuf::new()]);
    let _ = std::fs::remove_dir_all(&dir);
}
