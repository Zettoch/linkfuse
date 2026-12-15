//! Which new flows go through the tunnel (the mode and the app and domain lists of `[tunnel]`),
//! and how the tunnel treats them (`[bonding]` and `[games]`, 0.8).
//!
//! [`TunnelRules`] is one fixed rule set, asked once per new flow. [`LiveRules`] holds the
//! current set and lets the engine swap in a new one when the mode or a list changes, so the
//! change applies to new flows at once while running flows keep their decision.

use crate::config::{BondingConfig, BondingScope, GameRouteChoice, GamesConfig, TunnelConfig, TunnelMode};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, PoisonError, RwLock};

/// Domains suggested as direct (not through the tunnel) when a server is first paired: major
/// Indonesian banks and government sites, which may refuse or question foreign addresses. Each
/// bank is listed twice: its name, and a wildcard for the names below it (`ibank.klikbca.com`),
/// because a wildcard doesn't match the name itself. The user can edit or clear the list.
pub const SUGGESTED_DIRECT_DOMAINS: &[&str] = &[
    "klikbca.com",
    "*.klikbca.com",
    "bca.co.id",
    "*.bca.co.id",
    "bri.co.id",
    "*.bri.co.id",
    "bankmandiri.co.id",
    "*.bankmandiri.co.id",
    "bni.co.id",
    "*.bni.co.id",
    "*.go.id",
];

/// Longest domain name (without a trailing dot).
const MAX_DOMAIN_LEN: usize = 253;
/// Longest label in a domain name.
const MAX_LABEL_LEN: usize = 63;
/// Longest program file name.
const MAX_APP_LEN: usize = 255;

/// Checks a domain pattern from `tunnel.domains` and returns its stored form: lower-case,
/// without a trailing dot. Allowed: `name.tld` or `*.name.tld`. Labels use `a-z`, `0-9` and `-`
/// (not at either end), 1 to 63 characters; the name is at most 253 characters and has at least
/// two labels (after `*.`). `*` is only allowed as the whole first label. The error says why,
/// without the entry (the caller adds it).
pub fn normalize_domain(pattern: &str) -> Result<String, String> {
    let lower = pattern.to_ascii_lowercase();
    let name = lower.strip_suffix('.').unwrap_or(&lower);
    let base = name.strip_prefix("*.").unwrap_or(name);
    if base.len() > MAX_DOMAIN_LEN {
        return Err(format!("is longer than {MAX_DOMAIN_LEN} characters"));
    }
    let labels: Vec<&str> = base.split('.').collect();
    if labels.len() < 2 {
        return Err("needs at least two parts, like example.com or *.example.com".into());
    }
    for label in &labels {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(format!("has an empty part or a part longer than {MAX_LABEL_LEN} characters"));
        }
        if !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err("may only use letters a-z, digits, '-', '.' and a leading '*.' \
                        (write international names in their xn-- form)"
                .into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("has a part that starts or ends with '-'".into());
        }
    }
    if labels.last().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit())) {
        return Err("is not a domain name (IP addresses can't be listed)".into());
    }
    Ok(name.to_string())
}

/// Checks a program name from `tunnel.apps` and returns its stored form (lower-case). It must be
/// a file name only (no folder), end in `.exe`, and be at most 255 characters. The error says
/// why, without the entry (the caller adds it).
pub fn normalize_app(name: &str) -> Result<String, String> {
    if name.chars().count() > MAX_APP_LEN {
        return Err(format!("is longer than {MAX_APP_LEN} characters"));
    }
    if name.contains(['\\', '/', ':']) {
        return Err("must be a file name only, like discord.exe, without a folder".into());
    }
    if name.chars().any(|c| c.is_control() || "<>\"|?*".contains(c)) || name.trim() != name {
        return Err("is not a valid file name".into());
    }
    let lower = name.to_lowercase();
    match lower.strip_suffix(".exe") {
        Some(stem) if !stem.is_empty() => Ok(lower),
        _ => Err("must be a program file name ending in .exe, like discord.exe".into()),
    }
}

/// One fixed rule set: which new flows go through the tunnel, and how the tunnel treats them
/// (bonding, listed games).
///
/// The built-in always-direct traffic (private and LAN ranges, link-local, loopback, the
/// adapter's own subnet, the tunnel server, LinkFuse's own sockets) is not handled here; the
/// splitter checks it before asking these rules.
#[derive(Debug, Clone, Default)]
pub struct TunnelRules {
    mode: TunnelMode,
    /// Program file names, lower-case.
    apps: HashSet<String>,
    /// Exact domain names, lower-case.
    exact: HashSet<String>,
    /// The part after `*.` of each wildcard, lower-case.
    wildcards: HashSet<String>,
    /// Which tunnel flows are bonded.
    bonding: Bonding,
    /// The listed games by file name (lower-case): the name as listed, and its route.
    games: HashMap<String, (Arc<str>, GameRouteChoice)>,
    /// Every listed game is sent twice (and so goes through the server).
    send_twice: bool,
}

/// Which tunnel flows are bonded.
#[derive(Debug, Clone, Default)]
enum Bonding {
    #[default]
    Off,
    All,
    /// Only these programs (file names, lower-case).
    Listed(HashSet<String>),
}

impl TunnelRules {
    /// The rules of the `[tunnel]`, `[bonding]` and `[games]` sections. Uses `cfg.mode` as it
    /// is; pass a config whose mode is [`TunnelConfig::effective_mode`] if an unpaired tunnel
    /// must count as off.
    pub fn new(cfg: &TunnelConfig, bonding: &BondingConfig, games: &GamesConfig) -> Self {
        let mut rules = Self { mode: cfg.mode, ..Self::default() };
        rules.apps = cfg.apps.iter().map(|a| a.to_lowercase()).collect();
        for d in &cfg.domains {
            let d = d.to_ascii_lowercase();
            let d = d.strip_suffix('.').unwrap_or(&d);
            match d.strip_prefix("*.") {
                Some(base) => rules.wildcards.insert(base.to_string()),
                None => rules.exact.insert(d.to_string()),
            };
        }
        rules.bonding = match (bonding.enabled, bonding.scope) {
            (false, _) => Bonding::Off,
            (true, BondingScope::All) => Bonding::All,
            (true, BondingScope::Listed) => Bonding::Listed(bonding.apps.iter().map(|a| a.to_lowercase()).collect()),
        };
        for g in &games.apps {
            let name = g.name.to_lowercase();
            let listed: Arc<str> = Arc::from(name.as_str());
            rules.games.entry(name).or_insert((listed, g.route));
        }
        rules.send_twice = games.send_twice;
        rules
    }

    pub fn mode(&self) -> TunnelMode {
        self.mode
    }

    /// Whether the domain list has any entry. While it does, the DNS resolver refuses the
    /// browsers' encrypted DNS services, so domain rules can see the names.
    pub fn has_domains(&self) -> bool {
        !self.exact.is_empty() || !self.wildcards.is_empty()
    }

    /// Whether a flow's program can matter: the tunnel's app list has an entry, bonding is on
    /// for listed programs and lists some, or games are listed. Only then is it worth finding
    /// a flow's program.
    pub fn has_apps(&self) -> bool {
        self.has_tunnel_apps() || self.bonds_by_app() || self.has_games()
    }

    /// Whether the tunnel's own app list (`tunnel.apps`) has any entry.
    pub fn has_tunnel_apps(&self) -> bool {
        !self.apps.is_empty()
    }

    /// Whether bonding is on for listed programs only, and some are listed.
    pub fn bonds_by_app(&self) -> bool {
        matches!(&self.bonding, Bonding::Listed(apps) if !apps.is_empty())
    }

    /// Whether any game is listed.
    pub fn has_games(&self) -> bool {
        !self.games.is_empty()
    }

    /// Whether the listed games are sent twice (`games.send_twice`).
    pub fn send_twice(&self) -> bool {
        self.send_twice
    }

    /// How the tunnel treats a flow of `app` (its file name or full path; `None` if unknown)
    /// that goes through it. A listed game is marked as one, and sent twice when send twice is
    /// on; it is never bonded (its packets would wait to be put back in order). Any other flow
    /// is bonded while bonding is on for all tunnel traffic, or for its program.
    pub fn treatment(&self, app: Option<&str>) -> Treatment {
        let key = app.map(app_key);
        if key.as_deref().is_some_and(|k| self.games.contains_key(k)) {
            return Treatment { bonded: false, twice: self.send_twice, game: true };
        }
        let bonded = match &self.bonding {
            Bonding::Off => false,
            Bonding::All => true,
            Bonding::Listed(apps) => key.as_deref().is_some_and(|k| apps.contains(k)),
        };
        Treatment { bonded, ..Treatment::default() }
    }

    /// The route set for `app` (file name or full path) if it is a listed game.
    pub fn game(&self, app: &str) -> Option<GameRouteChoice> {
        self.listed_game(app).map(|(_, route)| route)
    }

    /// The listed game `app` (file name or full path) is, if any: its name as listed
    /// (lower-case) and its route.
    pub fn listed_game(&self, app: &str) -> Option<(Arc<str>, GameRouteChoice)> {
        if self.games.is_empty() {
            return None;
        }
        self.games.get(&*app_key(app)).map(|(name, route)| (Arc::clone(name), *route))
    }

    /// Whether a new flow goes through the tunnel. `app` is the program's file name or full path
    /// (`None` if unknown); `domain` is the name the program looked up (`None` if unknown).
    ///
    /// Off: never. All: always. Only listed: when the app or the domain is listed. All except:
    /// unless the app or the domain is listed. Matching ignores case. A domain matches an exact
    /// entry, or a wildcard `*.x.y` when it ends in `.x.y`; `*.x.y` does not match `x.y` itself.
    /// A trailing dot on the domain is ignored.
    pub fn wants_tunnel(&self, app: Option<&str>, domain: Option<&str>) -> bool {
        self.wants_tunnel_for(app, domain.as_slice())
    }

    /// Like [`TunnelRules::wants_tunnel`], for a flow whose address has several names (a shared
    /// CDN address). A listed name wins: Only listed sends the flow through the tunnel when any
    /// name is listed, All except sends it direct when any name is listed.
    pub fn wants_tunnel_for(&self, app: Option<&str>, names: &[impl AsRef<str>]) -> bool {
        match self.mode {
            TunnelMode::Off => false,
            TunnelMode::All => true,
            TunnelMode::OnlyListed => self.is_listed(app, names),
            TunnelMode::AllExcept => !self.is_listed(app, names),
        }
    }

    /// Whether the app or any of the names is on the lists (whatever the mode).
    pub fn is_listed(&self, app: Option<&str>, names: &[impl AsRef<str>]) -> bool {
        app.is_some_and(|a| self.app_listed(a)) || names.iter().any(|d| self.domain_listed(d.as_ref()))
    }

    fn app_listed(&self, app: &str) -> bool {
        if self.apps.is_empty() {
            return false;
        }
        self.apps.contains(&*app_key(app))
    }

    fn domain_listed(&self, domain: &str) -> bool {
        if self.exact.is_empty() && self.wildcards.is_empty() {
            return false;
        }
        let name = domain.strip_suffix('.').unwrap_or(domain);
        let name = lower(name, str::to_ascii_lowercase, |c: char| !c.is_ascii_uppercase());
        if self.exact.contains(&*name) {
            return true;
        }
        // Each suffix after a dot: for "a.b.go.id" that is "b.go.id", "go.id", "id".
        name.match_indices('.').any(|(i, _)| name.get(i + 1..).is_some_and(|s| self.wildcards.contains(s)))
    }
}

/// The form a program is matched in: its file name (without the folder), lower-case.
fn app_key(app: &str) -> Cow<'_, str> {
    let file = app.rsplit(['\\', '/']).next().unwrap_or(app);
    lower(file, str::to_lowercase, |c: char| c.is_lowercase() || !c.is_alphabetic())
}

/// `s` lower-cased, without a copy when it already is.
fn lower<'a>(s: &'a str, to_lower: fn(&str) -> String, is_lower: impl Fn(char) -> bool) -> Cow<'a, str> {
    if s.chars().all(is_lower) { Cow::Borrowed(s) } else { Cow::Owned(to_lower(s)) }
}

/// How the tunnel treats the packets of one flow (0.8). The default is 0.7.1's: none of these.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Treatment {
    /// Spread over several links (bonding).
    pub bonded: bool,
    /// Sent twice, on two links.
    pub twice: bool,
    /// A listed game: its packets go before bulk traffic.
    pub game: bool,
}

/// The current rule set, shared by every new flow and swapped as a whole when the settings
/// change. A flow that already holds a set (from [`LiveRules::get`]) keeps it.
#[derive(Debug, Default)]
pub struct LiveRules(RwLock<Arc<TunnelRules>>);

impl LiveRules {
    pub fn new(rules: TunnelRules) -> Self {
        Self(RwLock::new(Arc::new(rules)))
    }

    /// The current rule set. Cheap: one shared lock and a reference count.
    pub fn get(&self) -> Arc<TunnelRules> {
        // A panic while the lock was held can't leave a half-written Arc: use the value as is.
        self.0.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Use `rules` for every flow that starts from now on.
    pub fn replace(&self, rules: TunnelRules) {
        let new = Arc::new(rules);
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = new;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GameEntry, TunnelConfig, TunnelMode};

    /// The rules of a `[tunnel]` section alone (bonding off, no games).
    fn tunnel_only(cfg: &TunnelConfig) -> TunnelRules {
        TunnelRules::new(cfg, &BondingConfig::default(), &GamesConfig::default())
    }

    fn rules(mode: TunnelMode) -> TunnelRules {
        tunnel_only(&TunnelConfig {
            mode,
            apps: vec!["discord.exe".into()],
            domains: vec!["klikbca.com".into(), "*.go.id".into()],
            ..TunnelConfig::default()
        })
    }

    fn with(mode: TunnelMode, bonding: BondingConfig, games: GamesConfig) -> TunnelRules {
        TunnelRules::new(&TunnelConfig { mode, ..TunnelConfig::default() }, &bonding, &games)
    }

    fn bonding(enabled: bool, scope: BondingScope, apps: &[&str]) -> BondingConfig {
        BondingConfig { enabled, scope, apps: apps.iter().map(|a| a.to_string()).collect(), capped_links: Vec::new() }
    }

    fn games(send_twice: bool, list: &[(&str, GameRouteChoice)]) -> GamesConfig {
        let apps = list.iter().map(|(n, route)| GameEntry { name: n.to_string(), route: *route }).collect();
        GamesConfig { send_twice, apps }
    }

    const BONDED: Treatment = Treatment { bonded: true, twice: false, game: false };
    const PLAIN: Treatment = Treatment { bonded: false, twice: false, game: false };

    #[test]
    fn treatment_all_vs_listed() {
        use BondingScope::*;
        let apps = [None, Some("idm.exe"), Some("chrome.exe"), Some(r"C:\Program Files\IDM\IDMan.EXE")];
        // Off: nothing is bonded, whatever the scope says.
        for scope in [All, Listed] {
            let r = with(TunnelMode::All, bonding(false, scope, &["idm.exe", "idman.exe"]), GamesConfig::default());
            for app in apps {
                assert_eq!(r.treatment(app), PLAIN, "{scope:?} {app:?}");
            }
        }
        // All: every flow, also one whose program is unknown.
        let r = with(TunnelMode::All, bonding(true, All, &["idm.exe"]), GamesConfig::default());
        for app in apps {
            assert_eq!(r.treatment(app), BONDED, "{app:?}");
        }
        // Listed: only the listed programs (by file name, any case, a full path is fine).
        let r = with(TunnelMode::All, bonding(true, Listed, &["idm.exe", "IDMan.exe"]), GamesConfig::default());
        let want = [PLAIN, BONDED, PLAIN, BONDED];
        for (app, want) in apps.iter().zip(want) {
            assert_eq!(r.treatment(*app), want, "{app:?}");
        }
    }

    #[test]
    fn games_get_their_own_treatment_and_route() {
        use GameRouteChoice::*;
        let list = [("cs2.exe", Auto), ("Valorant.exe", Server), ("dota2.exe", Direct)];
        for send_twice in [false, true] {
            for scope in [BondingScope::All, BondingScope::Listed] {
                // Bonding on for everything, the games listed for bonding too: a game is never
                // bonded (its packets would wait for reordering), only marked and maybe sent twice.
                let b = bonding(true, scope, &["cs2.exe", "valorant.exe", "dota2.exe"]);
                let r = with(TunnelMode::AllExcept, b, games(send_twice, &list));
                for app in ["cs2.exe", r"D:\Games\VALORANT.exe", "/x/dota2.exe"] {
                    let t = r.treatment(Some(app));
                    assert_eq!(t, Treatment { bonded: false, twice: send_twice, game: true }, "{app}");
                }
                assert!(!r.treatment(Some("chrome.exe")).game);
            }
        }
        let r = with(TunnelMode::All, BondingConfig::default(), games(false, &list));
        assert_eq!(r.game("CS2.EXE"), Some(Auto));
        assert_eq!(r.game(r"C:\Riot\valorant.exe"), Some(Server));
        assert_eq!(r.game("dota2.exe"), Some(Direct));
        assert_eq!(r.game("chrome.exe"), None);
        assert_eq!(r.game("cs2.exe.bak"), None);
        let (name, route) = r.listed_game(r"C:\Riot\Valorant.EXE").expect("listed");
        assert_eq!((&*name, route), ("valorant.exe", Server), "the listed name, lower-case");
        assert!(r.has_games() && !r.send_twice());
        assert!(with(TunnelMode::All, BondingConfig::default(), games(true, &list)).send_twice());
        assert!(!TunnelRules::default().has_games());
    }

    #[test]
    fn has_apps_counts_bonding_by_program_and_games() {
        use BondingScope::*;
        let none = GamesConfig::default();
        let only_tunnel_apps = |b: BondingConfig, g: GamesConfig| {
            let r = with(TunnelMode::All, b, g);
            (r.has_apps(), r.has_tunnel_apps())
        };
        assert_eq!(only_tunnel_apps(BondingConfig::default(), none.clone()), (false, false));
        assert_eq!(only_tunnel_apps(bonding(true, Listed, &["idm.exe"]), none.clone()), (true, false));
        assert_eq!(only_tunnel_apps(bonding(true, Listed, &[]), none.clone()), (false, false), "nothing listed");
        let scope_all = bonding(true, All, &["idm.exe"]);
        assert_eq!(only_tunnel_apps(scope_all, none.clone()), (false, false), "the scope is all");
        assert_eq!(only_tunnel_apps(bonding(false, Listed, &["idm.exe"]), none.clone()), (false, false), "bonding off");
        let g = games(false, &[("cs2.exe", GameRouteChoice::Auto)]);
        assert_eq!(only_tunnel_apps(BondingConfig::default(), g), (true, false));
        // The tunnel's own app list still counts for both.
        let r = TunnelRules::new(
            &TunnelConfig { mode: TunnelMode::AllExcept, apps: vec!["discord.exe".into()], ..TunnelConfig::default() },
            &BondingConfig::default(),
            &none,
        );
        assert!(r.has_apps() && r.has_tunnel_apps());
    }

    #[test]
    fn tunnel_rules_default_treatment_is_0_7_1s() {
        let t = Treatment::default();
        assert_eq!(t, Treatment { bonded: false, twice: false, game: false });
    }

    #[test]
    fn wants_tunnel_per_mode_and_list() {
        use TunnelMode::*;
        // (app, domain) cases: app listed, domain listed, both, neither, none given.
        let cases: [(Option<&str>, Option<&str>); 5] = [
            (Some("discord.exe"), Some("example.com")),
            (Some("chrome.exe"), Some("klikbca.com")),
            (Some("discord.exe"), Some("klikbca.com")),
            (Some("chrome.exe"), Some("example.com")),
            (None, None),
        ];
        let table = [
            (Off, [false, false, false, false, false]),
            (All, [true, true, true, true, true]),
            (OnlyListed, [true, true, true, false, false]),
            (AllExcept, [false, false, false, true, true]),
        ];
        for (mode, want) in table {
            let r = rules(mode);
            for ((app, domain), want) in cases.iter().zip(want) {
                assert_eq!(r.wants_tunnel(*app, *domain), want, "{mode:?} app={app:?} domain={domain:?}");
            }
        }
        // Only one of the two known.
        let only = rules(OnlyListed);
        assert!(only.wants_tunnel(Some("discord.exe"), None));
        assert!(only.wants_tunnel(None, Some("klikbca.com")));
        assert!(!only.wants_tunnel(None, Some("example.com")));
        let except = rules(AllExcept);
        assert!(!except.wants_tunnel(None, Some("klikbca.com")));
        assert!(except.wants_tunnel(Some("chrome.exe"), None));
    }

    #[test]
    fn wants_tunnel_for_several_names_per_mode() {
        use TunnelMode::*;
        let none: &[&str] = &[];
        let unlisted: &[&str] = &["example.com", "cdn.example.net"];
        let listed: &[&str] = &["klikbca.com", "x.go.id"];
        let mixed: &[&str] = &["example.com", "klikbca.com", "cdn.example.net"];
        let names = [none, unlisted, listed, mixed];
        // Per mode: for an unlisted app, then a listed app; one value per name set above.
        let table = [
            (Off, [false, false, false, false], [false, false, false, false]),
            (All, [true, true, true, true], [true, true, true, true]),
            // A listed name wins: one listed name is enough.
            (OnlyListed, [false, false, true, true], [true, true, true, true]),
            (AllExcept, [true, true, false, false], [false, false, false, false]),
        ];
        for (mode, unlisted_app, listed_app) in table {
            let r = rules(mode);
            for (i, names) in names.iter().enumerate() {
                for (app, want) in [(Some("chrome.exe"), unlisted_app[i]), (Some("discord.exe"), listed_app[i])] {
                    assert_eq!(r.wants_tunnel_for(app, names), want, "{mode:?} app={app:?} names={names:?}");
                    assert_eq!(r.is_listed(app, names), app == Some("discord.exe") || i >= 2, "{app:?} {names:?}");
                }
                assert_eq!(r.wants_tunnel_for(None, names), unlisted_app[i], "{mode:?} no app, names={names:?}");
            }
        }
        // Owned names work too, and the one-name form agrees.
        let r = rules(AllExcept);
        let owned: Vec<Arc<str>> = vec![Arc::from("example.com"), Arc::from("KLIKBCA.com.")];
        assert!(!r.wants_tunnel_for(None, &owned));
        assert!(r.is_listed(None, &owned));
        for d in ["example.com", "klikbca.com"] {
            assert_eq!(r.wants_tunnel(None, Some(d)), r.wants_tunnel_for(None, &[d]));
        }
    }

    #[test]
    fn has_apps_counts_the_app_list() {
        assert!(rules(TunnelMode::AllExcept).has_apps());
        assert!(!TunnelRules::default().has_apps());
        let domains_only = tunnel_only(&TunnelConfig {
            mode: TunnelMode::AllExcept,
            domains: vec!["klikbca.com".into()],
            ..TunnelConfig::default()
        });
        assert!(!domains_only.has_apps());
    }

    #[test]
    fn has_domains_counts_exact_and_wildcard_entries() {
        let only = |domains: &[&str]| {
            tunnel_only(&TunnelConfig {
                mode: TunnelMode::AllExcept,
                apps: vec!["discord.exe".into()],
                domains: domains.iter().map(|d| d.to_string()).collect(),
                ..TunnelConfig::default()
            })
            .has_domains()
        };
        assert!(!only(&[]), "apps alone are not domain rules");
        assert!(only(&["klikbca.com"]) && only(&["*.go.id"]));
        assert!(!TunnelRules::default().has_domains());
    }

    #[test]
    fn matching_details() {
        let r = rules(TunnelMode::OnlyListed);
        let d = |name: &str| r.wants_tunnel(None, Some(name));
        // A wildcard matches names below it, not the name itself.
        assert!(d("pajak.go.id") && d("www.djp.pajak.go.id"));
        assert!(!d("go.id"), "*.go.id does not match go.id");
        assert!(!d("xgo.id") && !d("id"));
        // Exact names match only themselves.
        assert!(d("klikbca.com"));
        assert!(!d("www.klikbca.com") && !d("klikbca.com.evil.net") && !d("aklikbca.com"));
        // Case and a trailing dot don't matter.
        assert!(d("KlikBCA.COM") && d("klikbca.com.") && d("PAJAK.Go.Id."));
        assert!(!d("") && !d("."));
        // Apps: by file name, any case, a full path is fine.
        let a = |app: &str| r.wants_tunnel(Some(app), None);
        assert!(a("Discord.EXE"));
        assert!(a("C:\\Users\\me\\AppData\\Local\\Discord\\app-1.0\\Discord.exe"));
        assert!(a("\\Device\\HarddiskVolume3\\Apps\\discord.exe") && a("/x/discord.exe"));
        assert!(!a("discord.exe.bak") && !a("mydiscord.exe") && !a("C:\\discord.exe\\other.exe"));
    }

    #[test]
    fn rules_built_from_a_hand_made_config_still_match() {
        // Config files are lower-cased on load; a config made in code may not be.
        let r = tunnel_only(&TunnelConfig {
            mode: TunnelMode::OnlyListed,
            apps: vec!["Steam.exe".into()],
            domains: vec!["Example.COM.".into(), "*.Example.NET".into()],
            ..TunnelConfig::default()
        });
        assert!(r.wants_tunnel(Some("steam.exe"), None));
        assert!(r.wants_tunnel(None, Some("example.com")));
        assert!(r.wants_tunnel(None, Some("a.example.net")));
        assert!(!r.wants_tunnel(None, Some("example.net")));
    }

    #[test]
    fn live_rules_replace_is_seen_by_the_next_get() {
        let live = LiveRules::new(rules(TunnelMode::All));
        let old = live.get();
        assert!(old.wants_tunnel(None, Some("example.com")));
        live.replace(rules(TunnelMode::AllExcept));
        // The old set stays valid for whoever still holds it (a flow that already decided).
        assert!(old.wants_tunnel(None, Some("klikbca.com")));
        assert_eq!(old.mode(), TunnelMode::All);
        let new = live.get();
        assert_eq!(new.mode(), TunnelMode::AllExcept);
        assert!(!new.wants_tunnel(None, Some("klikbca.com")));
        assert_eq!(LiveRules::default().get().mode(), TunnelMode::Off);
    }

    #[test]
    fn a_poisoned_lock_does_not_panic() {
        let live = LiveRules::new(rules(TunnelMode::All));
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = live.0.write().expect("not poisoned yet");
            panic!("poison the lock");
        }));
        assert!(poisoned.is_err() && live.0.is_poisoned());
        assert_eq!(live.get().mode(), TunnelMode::All);
        live.replace(rules(TunnelMode::Off));
        assert_eq!(live.get().mode(), TunnelMode::Off);
    }

    #[test]
    fn the_suggested_list_keeps_the_banks_direct_under_all_except() {
        let r = tunnel_only(&TunnelConfig {
            mode: TunnelMode::AllExcept,
            domains: SUGGESTED_DIRECT_DOMAINS.iter().map(|d| d.to_string()).collect(),
            ..TunnelConfig::default()
        });
        for direct in [
            "klikbca.com",
            "ibank.klikbca.com",
            "bca.co.id",
            "www.bca.co.id",
            "bri.co.id",
            "ib.bri.co.id",
            "bankmandiri.co.id",
            "www.bankmandiri.co.id",
            "bni.co.id",
            "ibank.bni.co.id",
            "x.go.id",
            "djponline.pajak.go.id",
        ] {
            assert!(!r.wants_tunnel(None, Some(direct)), "{direct} must stay direct");
        }
        for tunnelled in ["example.com", "klikbca.com.evil.net", "notbca.co.id", "go.id"] {
            assert!(r.wants_tunnel(None, Some(tunnelled)), "{tunnelled} goes through the tunnel");
        }
    }

    #[test]
    fn suggested_direct_domains_are_valid_patterns() {
        assert_eq!(
            SUGGESTED_DIRECT_DOMAINS,
            [
                "klikbca.com",
                "*.klikbca.com",
                "bca.co.id",
                "*.bca.co.id",
                "bri.co.id",
                "*.bri.co.id",
                "bankmandiri.co.id",
                "*.bankmandiri.co.id",
                "bni.co.id",
                "*.bni.co.id",
                "*.go.id",
            ]
        );
        let list = SUGGESTED_DIRECT_DOMAINS.iter().map(|d| format!("\"{d}\"")).collect::<Vec<_>>().join(", ");
        let cfg = crate::Config::from_toml(&format!("[tunnel]\ndomains = [{list}]")).expect("valid");
        assert_eq!(cfg.tunnel.domains, SUGGESTED_DIRECT_DOMAINS);
    }

    #[test]
    fn several_names_case_paths_and_dots_are_handled() {
        use TunnelMode::*;
        let r = |mode| {
            tunnel_only(&TunnelConfig {
                mode,
                apps: vec!["Game.EXE".into()],
                domains: vec!["klikbca.com".into(), "*.klikbca.com".into()],
                ..TunnelConfig::default()
            })
        };
        let none: [&str; 0] = [];
        for mode in [Off, All, OnlyListed, AllExcept] {
            let r = r(mode);
            assert!(r.is_listed(None, &["a.example", "IBANK.KlikBCA.com."]));
            assert!(r.is_listed(None, &["klikbca.com", "a.example"]));
            assert!(!r.is_listed(None, &["a.example", "klikbca.com.evil.net", "notklikbca.com"]));
            assert!(!r.is_listed(None, &none));
            assert!(!r.is_listed(None, &[""]));
            assert!(r.is_listed(Some(r"C:\Games\GAME.exe"), &none));
            assert!(r.is_listed(Some("/opt/game.exe"), &["a.example"]));
            assert!(!r.is_listed(Some("game.exe.bak"), &none));
            assert!(!r.is_listed(Some(""), &none));
            let owned = vec![String::from("x.klikbca.com")];
            assert!(r.is_listed(None, &owned));
        }
        let mixed = ["a.example", "b.example", "www.klikbca.com", "c.example"];
        assert!(!r(AllExcept).wants_tunnel_for(None, &mixed));
        assert!(r(OnlyListed).wants_tunnel_for(None, &mixed));
        assert!(!r(Off).wants_tunnel_for(Some("game.exe"), &mixed));
        assert!(r(All).wants_tunnel_for(None, &none));
        for mode in [Off, All, OnlyListed, AllExcept] {
            for app in [None, Some("game.exe"), Some("chrome.exe")] {
                for d in [None, Some("klikbca.com"), Some("example.com")] {
                    let names: Vec<&str> = d.into_iter().collect();
                    assert_eq!(r(mode).wants_tunnel(app, d), r(mode).wants_tunnel_for(app, &names), "{mode:?} {app:?} {d:?}");
                }
            }
        }
    }

    #[test]
    fn empty_lists_never_match() {
        for mode in [TunnelMode::OnlyListed, TunnelMode::AllExcept] {
            let r = tunnel_only(&TunnelConfig { mode, ..TunnelConfig::default() });
            assert!(!r.has_apps() && !r.has_domains());
            assert!(!r.is_listed(Some("a.exe"), &["a.example"]));
            assert_eq!(r.wants_tunnel_for(Some("a.exe"), &["a.example"]), mode == TunnelMode::AllExcept);
        }
    }
}
