//! The routes learned for games set to "auto" (`[games] apps`): direct, or through the server.
//!
//! LinkFuse measures both routes to the addresses a game talks to while it runs (the direct
//! round-trip time, and the tunnel's plus the server's own), and [`GameRoutes::record`] keeps
//! the result. The better route applies once no live flow holds the old one: while one does, the
//! game's new flows take that flow's route (the splitter sees to that), so a match never uses two
//! routes. Every live flow holds it, but once the game has used UDP only its UDP flows do: a TCP
//! connection to a lobby often stays open between matches. A route changes only when the other
//! one is at least [`DECIDES_BY`] faster, so it doesn't flip on noise. A game never measured goes
//! direct.
//!
//! Kept in `%APPDATA%\LinkFuse\game-routes.toml` (read with a size limit and never through a
//! link, written atomically). A damaged file counts as empty: the games go direct again until
//! measured.

use crate::safe_write;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Most bytes read from the file. 64 games take about 6 KB.
pub const MAX_FILE_BYTES: u64 = 16 * 1024;
/// Most games remembered. A new one beyond that replaces the one recorded longest ago.
pub const MAX_GAMES: usize = 64;
/// How much faster the other route must be to replace the current one.
pub const DECIDES_BY: Duration = Duration::from_millis(3);
/// Longest round-trip time kept: longer ones are kept as this.
const MAX_RTT: Duration = Duration::from_secs(60);

/// The first line of the file.
const HEADER: &str =
    "# The routes LinkFuse learned for games set to \"auto\". Written by LinkFuse; safe to delete.\n\n";

/// The route a game learned.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Learned {
    /// Direct over a link (also before anything was measured).
    #[default]
    Direct,
    /// Through the tunnel and the server.
    Server,
}

/// What was learned for one game.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameRoute {
    /// The program's file name, lower-case.
    pub game: String,
    pub route: Learned,
    /// The last round-trip times measured: direct, and through the server.
    pub direct: Duration,
    pub via: Duration,
}

/// The learned routes, at most [`MAX_GAMES`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GameRoutes {
    /// Least recently recorded first.
    games: Vec<GameRoute>,
    /// Games that ran, but no address of theirs could be measured (see [`GameRoutes::unanswered`]).
    /// At most [`MAX_GAMES`], not saved.
    unanswered: Vec<String>,
}

/// The learned routes, shared by the splitter (which reads them for new flows) and the part
/// that measures (which records and saves them).
pub type SharedGameRoutes = Arc<RwLock<GameRoutes>>;

/// The file as read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    games: Vec<Entry>,
}

/// The file as written: [`File`], borrowing its entries.
#[derive(Serialize)]
struct FileOut<'a> {
    games: &'a [Entry],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    route: Learned,
    direct_us: u64,
    server_us: u64,
}

impl GameRoutes {
    /// The routes saved at `path`. A missing, unreadable, too large or damaged file (anything
    /// LinkFuse wouldn't have written) counts as empty. A link is not read.
    pub fn load(path: &Path) -> GameRoutes {
        let bytes = match safe_write::read_bounded(path, MAX_FILE_BYTES) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return GameRoutes::default(),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "the learned game routes can't be read; games go direct until measured again"
                );
                return GameRoutes::default();
            }
        };
        // The parser's message may quote the file, so it is not logged.
        match String::from_utf8(bytes).ok().and_then(|text| toml::from_str::<File>(&text).ok()).and_then(from_file) {
            Some(routes) => routes,
            None => {
                tracing::warn!("the learned game routes are damaged; games go direct until measured again");
                GameRoutes::default()
            }
        }
    }

    /// Saves the routes at `path` atomically, without following a link there. The file stays
    /// within [`MAX_FILE_BYTES`], so it can always be read again: when the games don't all fit
    /// (long names), the ones recorded longest ago are left out of the file.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let entries: Vec<Entry> = self
            .games
            .iter()
            .map(|g| Entry {
                name: g.game.clone(),
                route: g.route,
                direct_us: micros(g.direct),
                server_us: micros(g.via),
            })
            .collect();
        // Least recently recorded first: dropped from the front until the text fits.
        for first in 0..=entries.len() {
            let text = toml::to_string(&FileOut { games: entries.get(first..).unwrap_or_default() })
                .map_err(io::Error::other)?;
            let text = format!("{HEADER}{text}");
            if text.len() as u64 <= MAX_FILE_BYTES {
                if first > 0 {
                    tracing::info!(
                        left_out = first,
                        "the learned game routes don't all fit their file; the oldest are left out"
                    );
                }
                return safe_write::write_atomic(path, text.as_bytes());
            }
        }
        Err(io::Error::other("the learned game routes don't fit their file"))
    }

    /// The route for `game` (its file name, any case): direct until measured.
    pub fn route(&self, game: &str) -> Learned {
        self.get(game).map_or(Learned::Direct, |g| g.route)
    }

    /// What was learned for `game` (its file name, any case).
    pub fn get(&self, game: &str) -> Option<&GameRoute> {
        let key = game.to_lowercase();
        self.games.iter().find(|g| g.game == key)
    }

    /// Whether `game` (its file name, any case) was ever measured. A game never measured goes
    /// direct; the window can say why ("not measured yet, going direct").
    pub fn measured(&self, game: &str) -> bool {
        self.get(game).is_some()
    }

    /// Whether `game` (its file name, any case) ran since LinkFuse started, but could not be
    /// measured then or before. The window says "can't measure, going direct".
    pub fn unanswered(&self, game: &str) -> bool {
        let key = game.to_lowercase();
        self.unanswered.contains(&key)
    }

    /// Notes that `game` (its file name, any case) ran, but none of its addresses could be
    /// measured. Nothing for a game measured before: its result stays.
    pub fn note_unanswered(&mut self, game: &str) {
        let Ok(key) = crate::tunnel_rules::normalize_app(game) else { return };
        if self.measured(&key) || self.unanswered.contains(&key) {
            return;
        }
        while self.unanswered.len() >= MAX_GAMES {
            self.unanswered.remove(0);
        }
        self.unanswered.push(key);
    }

    /// Records a measurement for `game` (its file name, any case): the direct round-trip time,
    /// and the one through the server. The route changes only when the other one is at least
    /// [`DECIDES_BY`] faster. A name that isn't a program's file name is ignored.
    pub fn record(&mut self, game: &str, direct: Duration, via: Duration) {
        let Ok(key) = crate::tunnel_rules::normalize_app(game) else { return };
        let (direct, via) = (direct.min(MAX_RTT), via.min(MAX_RTT));
        let old = self.games.iter().position(|g| g.game == key).map(|i| self.games.remove(i));
        let current = old.map_or(Learned::Direct, |g| g.route);
        let route = if via + DECIDES_BY <= direct {
            Learned::Server
        } else if direct + DECIDES_BY <= via {
            Learned::Direct
        } else {
            current
        };
        while self.games.len() >= MAX_GAMES {
            self.games.remove(0);
        }
        self.unanswered.retain(|g| *g != key);
        self.games.push(GameRoute { game: key, route, direct, via });
    }

    /// How many games have a route.
    pub fn len(&self) -> usize {
        self.games.len()
    }

    pub fn is_empty(&self) -> bool {
        self.games.is_empty()
    }
}

fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// The routes in a file, if every entry is one LinkFuse writes: at most [`MAX_GAMES`], each a
/// program's file name in lower case, once, with times of at most [`MAX_RTT`].
fn from_file(file: File) -> Option<GameRoutes> {
    if file.games.len() > MAX_GAMES {
        return None;
    }
    let mut games: Vec<GameRoute> = Vec::with_capacity(file.games.len());
    for e in file.games {
        let stored = crate::tunnel_rules::normalize_app(&e.name).ok()?;
        let (direct, via) = (Duration::from_micros(e.direct_us), Duration::from_micros(e.server_us));
        if stored != e.name || direct > MAX_RTT || via > MAX_RTT || games.iter().any(|g| g.game == stored) {
            return None;
        }
        games.push(GameRoute { game: stored, route: e.route, direct, via });
    }
    Some(GameRoutes { games, unanswered: Vec::new() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_game_that_ran_without_an_answer_is_told_from_one_that_never_ran() {
        let ms = Duration::from_millis;
        let mut r = GameRoutes::default();
        assert!(!r.unanswered("cs2.exe"), "it never ran");
        r.note_unanswered("CS2.exe");
        assert!(r.unanswered("cs2.EXE"));
        assert_eq!((r.route("cs2.exe"), r.measured("cs2.exe")), (Learned::Direct, false));
        // Measured: no longer, and a later round without an answer keeps the result.
        r.record("cs2.exe", ms(50), ms(20));
        r.note_unanswered("cs2.exe");
        assert!(!r.unanswered("cs2.exe"));
        assert_eq!(r.route("cs2.exe"), Learned::Server);
        // Bounded.
        for i in 0..2 * MAX_GAMES {
            r.note_unanswered(&format!("g{i}.exe"));
        }
        assert_eq!(r.unanswered.len(), MAX_GAMES);
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("linkfuse-game-routes-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn game_routes_first_time_direct() {
        let r = GameRoutes::default();
        assert_eq!(r.route("cs2.exe"), Learned::Direct, "never measured: direct");
        assert!(r.get("cs2.exe").is_none() && r.is_empty());
        assert!(!r.measured("cs2.exe"), "never measured");
        let dir = tmp_dir("first");
        let loaded = GameRoutes::load(&dir.join("game-routes.toml"));
        assert_eq!(loaded, GameRoutes::default(), "no file: nothing learned");
        assert_eq!(loaded.route("cs2.exe"), Learned::Direct);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_needs_3_ms() {
        let mut r = GameRoutes::default();
        r.record("cs2.exe", ms(40), ms(38));
        assert_eq!(r.route("cs2.exe"), Learned::Direct, "2 ms better is not enough");
        let got = r.get("cs2.exe").expect("recorded");
        assert_eq!((got.direct, got.via), (ms(40), ms(38)), "the last measurement is kept");
        assert!(r.measured("CS2.exe") && !r.measured("dota2.exe"));
        r.record("cs2.exe", ms(40), ms(37));
        assert_eq!(r.route("cs2.exe"), Learned::Server, "3 ms better decides");
        r.record("cs2.exe", ms(39), ms(37));
        assert_eq!(r.route("cs2.exe"), Learned::Server, "inside 3 ms: the route stays");
        r.record("cs2.exe", ms(39), ms(41));
        assert_eq!(r.route("cs2.exe"), Learned::Server, "the direct route 2 ms better: still stays");
        r.record("CS2.EXE", ms(37), ms(40));
        assert_eq!(r.route("cs2.exe"), Learned::Direct, "direct 3 ms better decides (names in any case)");
        assert_eq!(r.len(), 1);
        // Other games are separate.
        r.record("valorant.exe", ms(80), ms(20));
        assert_eq!((r.route("valorant.exe"), r.route("cs2.exe")), (Learned::Server, Learned::Direct));
        // A name that isn't a program's is not kept (it could not be saved and read back).
        r.record("not a program", ms(90), ms(10));
        assert_eq!(r.len(), 2);
    }

    #[test]
    fn saved_routes_load_again() {
        let dir = tmp_dir("round-trip");
        let path = dir.join("game-routes.toml");
        let mut r = GameRoutes::default();
        r.record("cs2.exe", ms(45), ms(30));
        r.record("dota2.exe", ms(30), ms(45));
        r.save(&path).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("cs2.exe") && text.contains("server"), "{text}");
        let loaded = GameRoutes::load(&path);
        assert_eq!(loaded, r);
        assert_eq!(loaded.route("cs2.exe"), Learned::Server);
        assert_eq!(loaded.route("dota2.exe"), Learned::Direct);
        assert_eq!(loaded.get("cs2.exe").map(|g| (g.direct, g.via)), Some((ms(45), ms(30))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn damaged_file_is_empty() {
        let dir = tmp_dir("damaged");
        let path = dir.join("game-routes.toml");
        let good = "[[games]]\nname = \"cs2.exe\"\nroute = \"server\"\ndirect_us = 40000\nserver_us = 30000\n";
        std::fs::write(&path, good).expect("write");
        assert_eq!(GameRoutes::load(&path).route("cs2.exe"), Learned::Server, "a good file");
        for bad in [
            "not toml at all [[[",
            "[[games]]\nname = \"cs2.exe\"\nroute = \"faster\"\ndirect_us = 1\nserver_us = 1\n",
            "[[games]]\nname = \"cs2\"\nroute = \"server\"\ndirect_us = 1\nserver_us = 1\n",
            "[[games]]\nname = \"CS2.exe\"\nroute = \"server\"\ndirect_us = 1\nserver_us = 1\n",
            "[[games]]\nname = \"cs2.exe\"\nroute = \"server\"\ndirect_us = 1\n",
            "[[games]]\nname = \"cs2.exe\"\nroute = \"server\"\ndirect_us = 1\nserver_us = 1\nextra = 1\n",
            "[[games]]\nname = \"cs2.exe\"\nroute = \"server\"\ndirect_us = -1\nserver_us = 1\n",
            "[[games]]\nname = \"cs2.exe\"\nroute = \"server\"\ndirect_us = 999999999999\nserver_us = 1\n",
            // The same game twice.
            "[[games]]\nname = \"cs2.exe\"\nroute = \"server\"\ndirect_us = 1\nserver_us = 1\n\
             [[games]]\nname = \"cs2.exe\"\nroute = \"direct\"\ndirect_us = 1\nserver_us = 1\n",
        ] {
            std::fs::write(&path, bad).expect("write");
            assert_eq!(GameRoutes::load(&path), GameRoutes::default(), "{bad}");
        }
        std::fs::write(&path, [b'#', 0xff, b'\n']).expect("write");
        assert_eq!(GameRoutes::load(&path), GameRoutes::default(), "not UTF-8");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded() {
        // At most 64 games: a new one beyond that makes room by dropping the one recorded
        // longest ago.
        let mut r = GameRoutes::default();
        for i in 0..MAX_GAMES {
            r.record(&format!("g{i}.exe"), ms(50), ms(10));
        }
        assert_eq!(r.len(), MAX_GAMES);
        r.record("g0.exe", ms(50), ms(10)); // recorded again: now the most recent
        r.record("new.exe", ms(50), ms(10));
        assert_eq!(r.len(), MAX_GAMES);
        assert!(r.get("g1.exe").is_none(), "the oldest record made room");
        assert!(r.get("g0.exe").is_some() && r.get("new.exe").is_some());
        // Durations are kept within a minute.
        r.record("slow.exe", Duration::from_secs(3600), ms(10));
        assert_eq!(r.get("slow.exe").map(|g| g.direct), Some(Duration::from_secs(60)));

        let dir = tmp_dir("bounded");
        let path = dir.join("game-routes.toml");
        r.save(&path).expect("save");
        let size = std::fs::metadata(&path).expect("meta").len();
        assert!(size <= MAX_FILE_BYTES, "64 games fit the size limit: {size} bytes");
        assert_eq!(GameRoutes::load(&path), r);

        // 64 games with the longest names allowed (255 characters) don't all fit the size limit:
        // the file leaves out the ones recorded longest ago, and it loads again without error.
        let name = |i: usize| format!("{i:03}{}.exe", "x".repeat(248));
        let mut long = GameRoutes::default();
        for i in 0..MAX_GAMES {
            assert_eq!(name(i).chars().count(), 255);
            long.record(&name(i), ms(50), ms(10));
        }
        assert_eq!(long.len(), MAX_GAMES);
        long.save(&path).expect("save");
        let size = std::fs::metadata(&path).expect("meta").len();
        assert!(size <= MAX_FILE_BYTES, "kept within the size limit: {size} bytes");
        let loaded = GameRoutes::load(&path);
        assert!(loaded.len() >= MAX_GAMES / 2, "most of them are kept: {}", loaded.len());
        let kept = &long.games[MAX_GAMES - loaded.len()..];
        assert_eq!(loaded.games, kept, "the most recent ones, as recorded");
        assert!(loaded.get(&name(MAX_GAMES - 1)).is_some() && loaded.get(&name(0)).is_none());
        assert_eq!(long.len(), MAX_GAMES, "saving changes nothing in memory");

        // A bigger file is not read at all, and a file with more games than allowed is damaged.
        std::fs::write(&path, vec![b'#'; MAX_FILE_BYTES as usize + 1]).expect("write");
        assert_eq!(GameRoutes::load(&path), GameRoutes::default());
        let too_many: String = (0..=MAX_GAMES)
            .map(|i| format!("[[games]]\nname = \"g{i}.exe\"\nroute = \"direct\"\ndirect_us = 1\nserver_us = 1\n"))
            .collect();
        assert!(too_many.len() as u64 <= MAX_FILE_BYTES);
        std::fs::write(&path, too_many).expect("write");
        assert_eq!(GameRoutes::load(&path), GameRoutes::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_link_at_the_file_is_not_read_or_written_through() {
        let dir = tmp_dir("link");
        let target = dir.join("elsewhere.toml");
        let good = "[[games]]\nname = \"cs2.exe\"\nroute = \"server\"\ndirect_us = 40000\nserver_us = 30000\n";
        std::fs::write(&target, good).expect("write");
        let path = dir.join("game-routes.toml");
        if let Err(e) = std::os::windows::fs::symlink_file(&target, &path) {
            let why = format!("can't make a file link here ({e}); needs Developer Mode or admin");
            crate::safe_write::tests::skip_or_fail(&why);
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert_eq!(GameRoutes::load(&path), GameRoutes::default(), "a link is not read");
        let mut r = GameRoutes::default();
        r.record("dota2.exe", ms(10), ms(50));
        r.save(&path).expect("save replaces the link");
        assert_eq!(std::fs::read_to_string(&target).expect("read"), good, "the link's target is untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
