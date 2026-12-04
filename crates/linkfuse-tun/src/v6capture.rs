//! Capturing IPv6 on the LinkFuse adapter, only while some connection has internet IPv6.
//!
//! In `block` and `route` modes the adapter gets a unique-local address and the two IPv6
//! half-default routes (`::/1`, `8000::/1`), so Windows sends IPv6 internet traffic to LinkFuse.
//! But with that address and those routes, Windows also hands out IPv6 addresses for names on a
//! PC where no connection has internet IPv6, and programs try them first. Windows reports a
//! refused connection only after about 2 seconds (it sends the SYN again after a reset), so a
//! program waits its own fallback timer (about 200 ms) before it uses IPv4.
//!
//! So LinkFuse captures IPv6 only while some other adapter has internet IPv6
//! (`LinkTable::ipv6_elsewhere`). Otherwise Windows has no internet IPv6, and programs use IPv4
//! at once. Nothing can leak then, and nothing could be routed.
//!
//! [`V6Capture`] adds and removes the address and the routes. On: the address, then the
//! routes. Off: the routes, then the address, so there are never routes without the address.
//! A step that fails is tried again after a wait ([`RETRY_FIRST`], doubling up to
//! [`RETRY_MAX`]). [`OffDelay`] switches on at once, but off only after a while without
//! internet IPv6, so a connection that drops IPv6 for a moment doesn't make it go back and
//! forth.

use crate::routes::{Runner, RouteGuard, SPLIT_DEFAULT_V6_ROUTES};
use std::io;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

/// The adapter's IPv6 address while it captures IPv6: a fixed unique-local (ULA, fc00::/7)
/// address, never routed on the internet.
pub(crate) const ADAPTER_V6: Ipv6Addr = Ipv6Addr::new(0xfd4c, 0x696e, 0x6b46, 0, 0, 0, 0, 1);

/// Windows' ERROR_NOT_FOUND: removing an address that isn't there.
const ERROR_NOT_FOUND: i32 = 1168;

/// Adds (`true`) or removes (`false`) the adapter's IPv6 address (tests use a fake).
pub(crate) type AddressFn = Box<dyn FnMut(bool) -> io::Result<()> + Send>;

/// A step that keeps failing is logged as a warning at most this often (at debug otherwise).
pub(crate) const WARN_EVERY: Duration = Duration::from_secs(60);

/// How long no connection must have internet IPv6 before the capture goes off.
pub(crate) const OFF_AFTER: Duration = Duration::from_secs(10);

/// After a failed switch, the wait before the next try. Each failure in a row doubles it, up
/// to [`RETRY_MAX`].
pub(crate) const RETRY_FIRST: Duration = Duration::from_secs(5);

/// The longest wait between two tries of a switch that keeps failing.
pub(crate) const RETRY_MAX: Duration = Duration::from_secs(60);

/// What [`V6Capture::follow`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Switched {
    /// It was already as asked.
    Unchanged,
    /// IPv6 is captured now.
    On,
    /// IPv6 is not captured now.
    Off,
    /// A step failed; a call after the wait tries again.
    Failed,
    /// The last try failed and its wait isn't over: nothing was tried.
    Waiting,
}

/// The next try of a switch that failed.
#[derive(Debug, Clone, Copy)]
struct Retry {
    /// The state that failed.
    on: bool,
    /// Not before this.
    at: Instant,
    /// The wait that led to `at`.
    wait: Duration,
}

/// A step of [`V6Capture::switch`] that failed. The error's text says which.
#[derive(Debug)]
pub(crate) enum V6Error {
    /// Adding or removing the adapter's IPv6 address.
    Address(io::Error),
    /// Adding or removing an IPv6 route (netsh).
    Routes(io::Error),
}

impl V6Error {
    fn address(adding: bool, e: io::Error) -> Self {
        let verb = if adding { "adding" } else { "removing" };
        V6Error::Address(io::Error::new(e.kind(), format!("{verb} the adapter's IPv6 address {ADAPTER_V6}: {e}")))
    }
}

impl std::fmt::Display for V6Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            V6Error::Address(e) | V6Error::Routes(e) => e.fmt(f),
        }
    }
}

/// When to capture, from what the adapter scan says each check: on at once, off only after
/// [`OFF_AFTER`] (in whole-system mode) without internet IPv6 anywhere.
#[derive(Debug)]
pub(crate) struct OffDelay {
    off_after: Duration,
    /// Since when the scan says "no" while something is still captured.
    no_since: Option<Instant>,
}

impl OffDelay {
    pub(crate) fn new(off_after: Duration) -> Self {
        OffDelay { off_after, no_since: None }
    }

    /// Whether to capture now. `elsewhere`: some connection has internet IPv6 now.
    /// `captured`: some of the capture is there (not [`V6Capture::is_off`]).
    pub(crate) fn want(&mut self, elsewhere: bool, captured: bool, now: Instant) -> bool {
        if elsewhere || !captured {
            self.no_since = None;
            return elsewhere;
        }
        let since = *self.no_since.get_or_insert(now);
        now.saturating_duration_since(since) < self.off_after
    }
}

/// The adapter's IPv6 address and IPv6 routes. Dropping it removes the routes; the address goes
/// with the adapter.
pub(crate) struct V6Capture {
    address: AddressFn,
    has_address: bool,
    routes: RouteGuard,
    last_warn: Option<Instant>,
    /// After a failed switch: when to try it again.
    retry: Option<Retry>,
    /// Set by [`V6Capture::close`]: nothing is switched any more.
    closed: bool,
}

impl std::fmt::Debug for V6Capture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V6Capture")
            .field("has_address", &self.has_address)
            .field("routes", &self.routes)
            .field("retry", &self.retry)
            .field("closed", &self.closed)
            .finish()
    }
}

impl V6Capture {
    /// Nothing captured yet, on interface `if_index`. `run` runs netsh for the routes.
    pub(crate) fn new(if_index: u32, address: AddressFn, run: Runner) -> Self {
        let routes = RouteGuard::empty(if_index, run);
        V6Capture { address, has_address: false, routes, last_warn: None, retry: None, closed: false }
    }

    /// For when whole-system mode stops: removes the routes, and from then on nothing is
    /// switched (a check still running can't add them back). The address goes with the adapter.
    pub(crate) fn close(&mut self) {
        self.closed = true;
        if let Err(e) = self.routes.remove_all() {
            // Not fatal: the routes go away with the adapter anyway.
            tracing::debug!(error = %e, "removing the IPv6 routes failed");
        }
    }

    /// Whether there is nothing to do for `on`: it is already so, or the capture is closed.
    pub(crate) fn settled(&self, on: bool) -> bool {
        self.closed || self.is(on)
    }

    /// Whether [`V6Capture::follow`] has something to do for `on` at `now`: it isn't
    /// [`settled`](V6Capture::settled), and no wait after a failed try for `on` is running.
    /// Settled forgets the wait, so the other state and then `on` again is tried at once.
    pub(crate) fn due(&mut self, on: bool, now: Instant) -> bool {
        if self.settled(on) {
            self.retry = None;
            return false;
        }
        !self.waiting(on, now)
    }

    /// Whether switching to `on` failed last time and its wait isn't over at `now`. A wait for
    /// the other state doesn't count: a change of mind is tried at once.
    fn waiting(&self, on: bool, now: Instant) -> bool {
        self.retry.is_some_and(|r| r.on == on && now < r.at)
    }

    /// Whether the address and both routes are there.
    pub(crate) fn is_on(&self) -> bool {
        self.has_address && self.routes.holds(&SPLIT_DEFAULT_V6_ROUTES)
    }

    /// Whether neither the address nor a route is there.
    pub(crate) fn is_off(&self) -> bool {
        !self.has_address && self.routes.is_empty()
    }

    /// Whether it is as `on` asks.
    pub(crate) fn is(&self, on: bool) -> bool {
        if on { self.is_on() } else { self.is_off() }
    }

    /// Bring the adapter to `on`, skipping steps already done. `Err`: the first step that
    /// failed; the steps after it were not tried.
    pub(crate) fn switch(&mut self, on: bool) -> Result<(), V6Error> {
        if on {
            // Always the address first, also when it should be there already (someone may have
            // removed it): adding one that is there is no error (tun-rs 2.8.18's `add_address`
            // ignores ERROR_OBJECT_ALREADY_EXISTS), and the routes never go on without it.
            (self.address)(true).map_err(|e| V6Error::address(true, e))?;
            self.has_address = true;
            self.routes.add_missing(&SPLIT_DEFAULT_V6_ROUTES).map_err(V6Error::Routes)
        } else {
            // Routes first: while one is left, the address stays.
            self.routes.remove_all().map_err(V6Error::Routes)?;
            if self.has_address {
                match (self.address)(false) {
                    Ok(()) => {}
                    // Already gone (someone removed it): done, not a failure to try again.
                    Err(e) if e.raw_os_error() == Some(ERROR_NOT_FOUND) => {}
                    Err(e) => return Err(V6Error::address(false, e)),
                }
                self.has_address = false;
            }
            Ok(())
        }
    }

    /// [`V6Capture::switch`] for the check that runs a few times a second: does nothing when it is
    /// [`settled`](V6Capture::settled) or while the wait after a failed try for `on` runs. A
    /// failure starts a wait of [`RETRY_FIRST`], doubled by each failure in a row up to
    /// [`RETRY_MAX`]; a success or a change to the other state ends it. A failure is logged (as a
    /// warning at most every [`WARN_EVERY`]).
    pub(crate) fn follow(&mut self, on: bool, now: Instant) -> Switched {
        if self.settled(on) {
            self.retry = None;
            return Switched::Unchanged;
        }
        if self.waiting(on, now) {
            return Switched::Waiting;
        }
        match self.switch(on) {
            Ok(()) => {
                self.last_warn = None;
                self.retry = None;
                if on { Switched::On } else { Switched::Off }
            }
            Err(e) => {
                let wait = match self.retry {
                    Some(r) if r.on == on => (r.wait * 2).min(RETRY_MAX),
                    _ => RETRY_FIRST,
                };
                self.retry = Some(Retry { on, at: now + wait, wait });
                let what = if on {
                    "cannot capture IPv6 on the LinkFuse adapter"
                } else {
                    "cannot stop capturing IPv6 on the LinkFuse adapter"
                };
                let secs = wait.as_secs();
                if self.last_warn.is_none_or(|t| now.saturating_duration_since(t) >= WARN_EVERY) {
                    self.last_warn = Some(now);
                    tracing::warn!(error = %e, "{what}; trying again in {secs} s");
                } else {
                    tracing::debug!(error = %e, "{what}; trying again in {secs} s");
                }
                Switched::Failed
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ADD_V6: &str = "add address";
    const REMOVE_V6: &str = "remove address";
    const ADD_1: &str = "interface ipv6 add route prefix=::/1 interface=7 nexthop=:: metric=1 store=active";
    const ADD_2: &str = "interface ipv6 add route prefix=8000::/1 interface=7 nexthop=:: metric=1 store=active";
    const DEL_1: &str = "interface ipv6 delete route prefix=::/1 interface=7 nexthop=:: store=active";
    const DEL_2: &str = "interface ipv6 delete route prefix=8000::/1 interface=7 nexthop=:: store=active";

    /// A fake address step that writes to `log` and fails while `fails` is above zero (and
    /// counts it down).
    fn address(log: &'static Mutex<Vec<String>>, fails: &'static AtomicUsize) -> AddressFn {
        Box::new(move |add| {
            log.lock().expect("lock").push(if add { ADD_V6 } else { REMOVE_V6 }.to_string());
            if fails.load(Ordering::SeqCst) > 0 {
                fails.fetch_sub(1, Ordering::SeqCst);
                return Err(io::Error::other("refused"));
            }
            Ok(())
        })
    }

    /// The calls so far, with the two route calls of one step in a fixed order (`::/1` first:
    /// they run at once).
    fn calls(log: &Mutex<Vec<String>>) -> Vec<String> {
        let mut v = log.lock().expect("lock").clone();
        for w in 0..v.len().saturating_sub(1) {
            if v[w].contains("prefix=8000::/1 ") && v[w + 1].contains("prefix=::/1 ") {
                v.swap(w, w + 1);
            }
        }
        v
    }

    fn take(log: &Mutex<Vec<String>>) -> Vec<String> {
        let v = calls(log);
        log.lock().expect("lock").clear();
        v
    }

    static ORDER: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static ORDER_FAILS: AtomicUsize = AtomicUsize::new(0);
    fn order_run(args: &[String]) -> io::Result<()> {
        ORDER.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    #[test]
    fn on_adds_the_address_then_the_routes_and_off_removes_them_the_other_way() {
        let now = Instant::now();
        let mut c = V6Capture::new(7, address(&ORDER, &ORDER_FAILS), order_run);
        assert!(c.is_off() && !c.is_on());
        assert_eq!(c.follow(false, now), Switched::Unchanged, "already off");
        assert!(take(&ORDER).is_empty());

        assert_eq!(c.follow(true, now), Switched::On);
        assert_eq!(take(&ORDER), [ADD_V6, ADD_1, ADD_2]);
        assert!(c.is_on() && !c.is_off());
        assert_eq!(c.follow(true, now), Switched::Unchanged, "no double add");
        assert!(take(&ORDER).is_empty());

        assert_eq!(c.follow(false, now), Switched::Off);
        assert_eq!(take(&ORDER), [DEL_1, DEL_2, REMOVE_V6]);
        assert!(c.is_off());
        assert_eq!(c.follow(false, now), Switched::Unchanged);
        assert!(take(&ORDER).is_empty());

        // On again, then dropped: the routes go, the address goes with the adapter.
        assert_eq!(c.follow(true, now), Switched::On);
        take(&ORDER);
        drop(c);
        assert_eq!(take(&ORDER), [DEL_1, DEL_2]);
    }

    static ADDR_FAIL: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static ADDR_FAILS: AtomicUsize = AtomicUsize::new(0);
    fn addr_fail_run(args: &[String]) -> io::Result<()> {
        ADDR_FAIL.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    #[test]
    fn a_failed_address_adds_no_routes_and_is_tried_again() {
        let now = Instant::now();
        ADDR_FAILS.store(1, Ordering::SeqCst);
        let mut c = V6Capture::new(7, address(&ADDR_FAIL, &ADDR_FAILS), addr_fail_run);
        assert_eq!(c.follow(true, now), Switched::Failed);
        assert_eq!(take(&ADDR_FAIL), [ADD_V6], "no routes without the address");
        assert!(c.is_off());
        assert_eq!(c.follow(true, now), Switched::Waiting, "not before its wait is over");
        assert!(take(&ADDR_FAIL).is_empty());
        assert_eq!(c.follow(true, now + RETRY_FIRST), Switched::On);
        assert_eq!(take(&ADDR_FAIL), [ADD_V6, ADD_1, ADD_2]);
        assert!(c.is_on());
    }

    static ROUTE_FAIL: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static ROUTE_FAIL_ADDR: AtomicUsize = AtomicUsize::new(0);
    static ROUTE_FAILS: AtomicUsize = AtomicUsize::new(0);
    /// Refuses adding `8000::/1` while `ROUTE_FAILS` is above zero.
    fn route_fail_run(args: &[String]) -> io::Result<()> {
        let line = args.join(" ");
        ROUTE_FAIL.lock().expect("lock").push(line.clone());
        if line == ADD_2 && ROUTE_FAILS.load(Ordering::SeqCst) > 0 {
            ROUTE_FAILS.fetch_sub(1, Ordering::SeqCst);
            return Err(io::Error::other("refused"));
        }
        Ok(())
    }

    #[test]
    fn a_failed_route_is_tried_again_alone_after_the_address() {
        let now = Instant::now();
        ROUTE_FAILS.store(2, Ordering::SeqCst);
        let mut c = V6Capture::new(7, address(&ROUTE_FAIL, &ROUTE_FAIL_ADDR), route_fail_run);
        assert_eq!(c.follow(true, now), Switched::Failed);
        assert_eq!(take(&ROUTE_FAIL), [ADD_V6, ADD_1, ADD_2]);
        assert!(!c.is_on() && !c.is_off());
        // The address step again (it may have gone; adding one that is there is no error),
        // then only the missing route: the other route is not added twice.
        let next = now + RETRY_FIRST;
        assert_eq!(c.follow(true, next), Switched::Failed);
        assert_eq!(take(&ROUTE_FAIL), [ADD_V6, ADD_2]);
        assert_eq!(c.follow(true, next + RETRY_FIRST * 2), Switched::On);
        assert_eq!(take(&ROUTE_FAIL), [ADD_V6, ADD_2]);
        assert!(c.is_on());
    }

    static GONE: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn gone_run(args: &[String]) -> io::Result<()> {
        GONE.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    #[test]
    fn an_address_already_gone_counts_as_removed() {
        let now = Instant::now();
        let removals = std::sync::Arc::new(AtomicUsize::new(0));
        let count = std::sync::Arc::clone(&removals);
        let address: AddressFn = Box::new(move |add| {
            GONE.lock().expect("lock").push(if add { ADD_V6 } else { REMOVE_V6 }.to_string());
            if add {
                return Ok(());
            }
            count.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::from_raw_os_error(1168)) // ERROR_NOT_FOUND
        });
        let mut c = V6Capture::new(7, address, gone_run);
        assert_eq!(c.follow(true, now), Switched::On);
        take(&GONE);
        assert_eq!(c.follow(false, now), Switched::Off, "not a failure to retry forever");
        assert_eq!(take(&GONE), [DEL_1, DEL_2, REMOVE_V6]);
        assert!(c.is_off());
        assert_eq!(c.follow(false, now), Switched::Unchanged);
        assert_eq!(removals.load(Ordering::SeqCst), 1);
        // Back on: the address first, as always.
        assert_eq!(c.follow(true, now), Switched::On);
        assert_eq!(take(&GONE), [ADD_V6, ADD_1, ADD_2]);
    }

    #[test]
    fn address_errors_say_which_address_and_route_errors_are_netshs() {
        let addr = V6Error::address(true, io::Error::other("Access is denied."));
        assert_eq!(addr.to_string(), "adding the adapter's IPv6 address fd4c:696e:6b46::1: Access is denied.");
        assert!(matches!(addr, V6Error::Address(_)));
        let gone = V6Error::address(false, io::Error::other("x"));
        assert!(gone.to_string().starts_with("removing the adapter's IPv6 address fd4c:696e:6b46::1"));
        assert_eq!(V6Error::Routes(io::Error::other("netsh failed")).to_string(), "netsh failed");
    }

    #[test]
    fn capture_goes_on_at_once_and_off_only_after_a_while_without_ipv6() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut d = OffDelay::new(OFF_AFTER);
        assert!(!d.want(false, false, t0), "nothing captured, no IPv6: stays off");
        assert!(d.want(true, false, t0), "IPv6 found: on at once");
        // IPv6 gone while captured: stays on for OFF_AFTER.
        assert!(d.want(false, true, t0 + s(1)));
        assert!(d.want(false, true, t0 + s(10)));
        assert!(!d.want(false, true, t0 + s(11)), "ten seconds without IPv6: off");
        // Off failed (still partly captured): still off, tried again.
        assert!(!d.want(false, true, t0 + s(12)));
        // Back for a moment: the wait starts over.
        assert!(d.want(true, true, t0 + s(13)));
        assert!(d.want(false, true, t0 + s(14)));
        assert!(d.want(false, true, t0 + s(23)));
        assert!(!d.want(false, true, t0 + s(24)));
        // Once off: no IPv6 stays off, without waiting.
        assert!(!d.want(false, false, t0 + s(25)));
    }

    #[test]
    fn switching_off_halfway_removes_only_what_is_there() {
        let now = Instant::now();
        static HALF: Mutex<Vec<String>> = Mutex::new(Vec::new());
        static HALF_ADDR: AtomicUsize = AtomicUsize::new(0);
        static HALF_FAILS: AtomicUsize = AtomicUsize::new(1);
        fn run(args: &[String]) -> io::Result<()> {
            let line = args.join(" ");
            HALF.lock().expect("lock").push(line.clone());
            if line == ADD_2 && HALF_FAILS.load(Ordering::SeqCst) > 0 {
                HALF_FAILS.fetch_sub(1, Ordering::SeqCst);
                return Err(io::Error::other("refused"));
            }
            Ok(())
        }
        let mut c = V6Capture::new(7, address(&HALF, &HALF_ADDR), run);
        assert_eq!(c.follow(true, now), Switched::Failed);
        take(&HALF);
        // IPv6 went away before the second route was added.
        assert_eq!(c.follow(false, now), Switched::Off);
        assert_eq!(take(&HALF), [DEL_1, REMOVE_V6]);
        assert!(c.is_off());
    }

    static DEL_FAIL: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static DEL_FAIL_ADDR: AtomicUsize = AtomicUsize::new(0);
    static DEL_FAILS: AtomicUsize = AtomicUsize::new(0);
    /// Refuses deleting `::/1` while `DEL_FAILS` is above zero.
    fn del_fail_run(args: &[String]) -> io::Result<()> {
        let line = args.join(" ");
        DEL_FAIL.lock().expect("lock").push(line.clone());
        if line == DEL_1 && DEL_FAILS.load(Ordering::SeqCst) > 0 {
            DEL_FAILS.fetch_sub(1, Ordering::SeqCst);
            return Err(io::Error::other("refused"));
        }
        Ok(())
    }

    #[test]
    fn a_route_that_cant_be_removed_keeps_the_address_until_it_goes() {
        let now = Instant::now();
        let mut c = V6Capture::new(7, address(&DEL_FAIL, &DEL_FAIL_ADDR), del_fail_run);
        assert_eq!(c.follow(true, now), Switched::On);
        take(&DEL_FAIL);
        DEL_FAILS.store(1, Ordering::SeqCst);
        assert_eq!(c.follow(false, now), Switched::Failed);
        assert_eq!(take(&DEL_FAIL), [DEL_1, DEL_2], "the address stays: never routes without it");
        assert!(!c.is_off());
        assert_eq!(c.follow(false, now + RETRY_FIRST), Switched::Off);
        assert_eq!(take(&DEL_FAIL), [DEL_1, REMOVE_V6], "only the route that is left, then the address");
        assert!(c.is_off());
    }

    static ADDR_DEL: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static ADDR_DEL_FAILS: AtomicUsize = AtomicUsize::new(0);
    fn addr_del_run(args: &[String]) -> io::Result<()> {
        ADDR_DEL.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    #[test]
    fn an_address_that_cant_be_removed_is_tried_again_alone() {
        let now = Instant::now();
        let mut c = V6Capture::new(7, address(&ADDR_DEL, &ADDR_DEL_FAILS), addr_del_run);
        assert_eq!(c.follow(true, now), Switched::On);
        take(&ADDR_DEL);
        ADDR_DEL_FAILS.store(1, Ordering::SeqCst);
        assert_eq!(c.follow(false, now), Switched::Failed);
        assert_eq!(take(&ADDR_DEL), [DEL_1, DEL_2, REMOVE_V6]);
        let later = now + RETRY_FIRST;
        assert_eq!(c.follow(false, later), Switched::Off);
        assert_eq!(take(&ADDR_DEL), [REMOVE_V6]);
        // Back on: the address, then the routes.
        assert_eq!(c.follow(true, later), Switched::On);
        assert_eq!(take(&ADDR_DEL), [ADD_V6, ADD_1, ADD_2]);
    }

    static CLOSE: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static CLOSE_ADDR: AtomicUsize = AtomicUsize::new(0);
    fn close_run(args: &[String]) -> io::Result<()> {
        CLOSE.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    #[test]
    fn once_closed_the_routes_are_gone_and_nothing_brings_them_back() {
        let now = Instant::now();
        let mut c = V6Capture::new(7, address(&CLOSE, &CLOSE_ADDR), close_run);
        assert_eq!(c.follow(true, now), Switched::On);
        take(&CLOSE);
        c.close();
        assert_eq!(take(&CLOSE), [DEL_1, DEL_2], "the address goes with the adapter");
        assert!(c.settled(true) && c.settled(false));
        assert_eq!(c.follow(true, now), Switched::Unchanged);
        assert_eq!(c.follow(false, now), Switched::Unchanged);
        drop(c);
        assert!(take(&CLOSE).is_empty(), "nothing left to remove");
    }

    static WARN: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static WARN_FAILS: AtomicUsize = AtomicUsize::new(usize::MAX);
    fn warn_run(args: &[String]) -> io::Result<()> {
        WARN.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    #[test]
    fn a_step_that_keeps_failing_waits_longer_each_time_and_warns_once_a_minute() {
        let log = crate::testlog::record();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut c = V6Capture::new(7, address(&WARN, &WARN_FAILS), warn_run);
        let warnings = || log.matching(tracing::Level::WARN, "IPv6").len();
        // Checked every second for 200 s: tried only when the wait is over.
        let mut tries = Vec::new();
        for s in 0..=200 {
            match c.follow(true, at(s)) {
                Switched::Failed => tries.push(s),
                Switched::Waiting => assert!(!c.due(true, at(s)), "the watch skips it too"),
                other => panic!("{other:?} at {s} s"),
            }
        }
        assert_eq!(tries, [0, 5, 15, 35, 75, 135, 195], "5 s, then twice as long each time, at most 60 s");
        assert_eq!(take(&WARN), [ADD_V6; 7], "once per try, and no routes without the address");
        assert_eq!(warnings(), 4, "the first, then at most once a minute: at 0, 75, 135 and 195 s");
        assert_eq!(log.matching(tracing::Level::DEBUG, "IPv6").len(), 3);
        assert_eq!(log.matching(tracing::Level::WARN, "trying again in 60 s").len(), 3);

        // A success ends the wait; the next failure waits 5 s again and is warned at once.
        WARN_FAILS.store(0, Ordering::SeqCst);
        assert!(!c.due(true, at(254)) && c.due(true, at(255)));
        assert_eq!(c.follow(true, at(255)), Switched::On);
        WARN_FAILS.store(1, Ordering::SeqCst);
        assert_eq!(c.follow(false, at(256)), Switched::Failed, "the routes go; the address removal fails");
        assert_eq!(warnings(), 5, "a new failure after a success: warned at once");
        assert_eq!(c.follow(false, at(260)), Switched::Waiting);
        assert_eq!(c.follow(false, at(261)), Switched::Off);
        assert_eq!(warnings(), 5);
    }

    static CHANGE: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static CHANGE_FAILS: AtomicUsize = AtomicUsize::new(usize::MAX);
    fn change_run(args: &[String]) -> io::Result<()> {
        CHANGE.lock().expect("lock").push(args.join(" "));
        Ok(())
    }

    #[test]
    fn asking_for_the_other_state_ends_the_wait() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut c = V6Capture::new(7, address(&CHANGE, &CHANGE_FAILS), change_run);
        // On fails twice: the wait is 10 s now.
        assert_eq!(c.follow(true, at(0)), Switched::Failed);
        assert_eq!(c.follow(true, at(5)), Switched::Failed);
        assert!(!c.due(true, at(14)));
        // No IPv6 any more: off is already so (the address never went on), and the wait goes.
        assert!(!c.due(false, at(6)), "nothing to do for off");
        assert_eq!(c.follow(false, at(6)), Switched::Unchanged);
        // IPv6 back a moment later: tried at once, and a failure waits 5 s again.
        assert!(c.due(true, at(7)));
        assert_eq!(c.follow(true, at(7)), Switched::Failed);
        assert_eq!(c.follow(true, at(11)), Switched::Waiting);
        CHANGE_FAILS.store(0, Ordering::SeqCst);
        assert_eq!(c.follow(true, at(12)), Switched::On);
        assert!(!c.due(true, at(12)), "on: nothing to do");
    }
}
