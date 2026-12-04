//! Capturing IPv6 on the LinkFuse adapter, only while some connection has IPv6.
//!
//! In `block` and `route` modes the adapter gets a unique-local address and the two IPv6
//! half-default routes (`::/1`, `8000::/1`), so Windows sends IPv6 internet traffic to LinkFuse.
//! But with that address and those routes, Windows also hands out IPv6 addresses for names on a
//! PC where no connection has IPv6, and programs try them first. Windows reports a refused
//! connection only after about 2 seconds (it sends the SYN again after a reset), so a program
//! waits its own fallback timer (about 200 ms) before it uses IPv4.
//!
//! So LinkFuse captures IPv6 only while some other adapter has internet IPv6
//! (`LinkTable::ipv6_elsewhere`). Otherwise Windows has no IPv6, and programs use IPv4 at once.
//! Nothing can leak then, and nothing could be routed.
//!
//! [`V6Capture`] adds and removes the address and the routes. On: the address, then the
//! routes. Off: the routes, then the address, so there are never routes without the address.
//! A step that fails is tried again at the next check.

use crate::routes::{Runner, RouteGuard, SPLIT_DEFAULT_V6_ROUTES};
use std::io;
use std::time::{Duration, Instant};

/// Adds (`true`) or removes (`false`) the adapter's IPv6 address (tests use a fake).
pub(crate) type AddressFn = Box<dyn FnMut(bool) -> io::Result<()> + Send>;

/// A step that keeps failing is logged as a warning at most this often (at debug otherwise).
pub(crate) const WARN_EVERY: Duration = Duration::from_secs(60);

/// What [`V6Capture::follow`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Switched {
    /// It was already as asked.
    Unchanged,
    /// IPv6 is captured now.
    On,
    /// IPv6 is not captured now.
    Off,
    /// A step failed; the next call tries again.
    Failed,
}

/// The adapter's IPv6 address and IPv6 routes. Dropping it removes the routes; the address goes
/// with the adapter.
pub(crate) struct V6Capture {
    address: AddressFn,
    has_address: bool,
    routes: RouteGuard,
    last_warn: Option<Instant>,
    /// Set by [`V6Capture::close`]: nothing is switched any more.
    closed: bool,
}

impl std::fmt::Debug for V6Capture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V6Capture")
            .field("has_address", &self.has_address)
            .field("routes", &self.routes)
            .field("closed", &self.closed)
            .finish()
    }
}

impl V6Capture {
    /// Nothing captured yet, on interface `if_index`. `run` runs netsh for the routes.
    pub(crate) fn new(if_index: u32, address: AddressFn, run: Runner) -> Self {
        let routes = RouteGuard::empty(if_index, run);
        V6Capture { address, has_address: false, routes, last_warn: None, closed: false }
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
    pub(crate) fn switch(&mut self, on: bool) -> io::Result<()> {
        if on {
            if !self.has_address {
                (self.address)(true)?;
                self.has_address = true;
            }
            self.routes.add_missing(&SPLIT_DEFAULT_V6_ROUTES)
        } else {
            // Routes first: while one is left, the address stays.
            self.routes.remove_all()?;
            if self.has_address {
                (self.address)(false)?;
                self.has_address = false;
            }
            Ok(())
        }
    }

    /// [`V6Capture::switch`] for the check that runs each second: does nothing when it is
    /// [`settled`](V6Capture::settled), and logs a failure (as a warning at most every
    /// [`WARN_EVERY`]).
    pub(crate) fn follow(&mut self, on: bool, now: Instant) -> Switched {
        if self.settled(on) {
            return Switched::Unchanged;
        }
        match self.switch(on) {
            Ok(()) => {
                self.last_warn = None;
                if on { Switched::On } else { Switched::Off }
            }
            Err(e) => {
                let what = if on { "cannot capture IPv6 on the LinkFuse adapter" } else { "cannot stop capturing IPv6 on the LinkFuse adapter" };
                if self.last_warn.is_none_or(|t| now.saturating_duration_since(t) >= WARN_EVERY) {
                    self.last_warn = Some(now);
                    tracing::warn!(error = %e, "{what}; trying again each second");
                } else {
                    tracing::debug!(error = %e, "{what}");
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
        assert_eq!(c.follow(true, now), Switched::On);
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
    fn a_failed_route_is_tried_again_alone() {
        let now = Instant::now();
        ROUTE_FAILS.store(2, Ordering::SeqCst);
        let mut c = V6Capture::new(7, address(&ROUTE_FAIL, &ROUTE_FAIL_ADDR), route_fail_run);
        assert_eq!(c.follow(true, now), Switched::Failed);
        assert_eq!(take(&ROUTE_FAIL), [ADD_V6, ADD_1, ADD_2]);
        assert!(!c.is_on() && !c.is_off());
        // Only the missing route: the address and the other route are not added twice.
        assert_eq!(c.follow(true, now), Switched::Failed);
        assert_eq!(take(&ROUTE_FAIL), [ADD_2]);
        assert_eq!(c.follow(true, now), Switched::On);
        assert_eq!(take(&ROUTE_FAIL), [ADD_2]);
        assert!(c.is_on());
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
        assert_eq!(c.follow(false, now), Switched::Off);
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
        assert_eq!(c.follow(false, now), Switched::Off);
        assert_eq!(take(&ADDR_DEL), [REMOVE_V6]);
        // Back on: the address, then the routes.
        assert_eq!(c.follow(true, now), Switched::On);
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
    fn a_step_that_keeps_failing_warns_once_a_minute() {
        let log = crate::testlog::record();
        let t0 = Instant::now();
        let mut c = V6Capture::new(7, address(&WARN, &WARN_FAILS), warn_run);
        let warnings = || log.matching(tracing::Level::WARN, "IPv6").len();
        for s in 0..60 {
            assert_eq!(c.follow(true, t0 + Duration::from_secs(s)), Switched::Failed);
        }
        assert_eq!(warnings(), 1, "once, then quiet");
        assert_eq!(log.matching(tracing::Level::DEBUG, "IPv6").len(), 59);
        assert_eq!(c.follow(true, t0 + WARN_EVERY), Switched::Failed);
        assert_eq!(warnings(), 2, "again after a minute");
        // A success, then a new failure: warned at once.
        WARN_FAILS.store(0, Ordering::SeqCst);
        assert_eq!(c.follow(true, t0 + WARN_EVERY), Switched::On);
        WARN_FAILS.store(1, Ordering::SeqCst);
        let later = t0 + WARN_EVERY + Duration::from_secs(1);
        assert_eq!(c.follow(false, later), Switched::Failed, "the routes go; the address removal fails");
        assert_eq!(warnings(), 3, "a new failure after a success: warned at once");
        assert_eq!(c.follow(false, later), Switched::Off);
        assert_eq!(warnings(), 3);
    }
}
