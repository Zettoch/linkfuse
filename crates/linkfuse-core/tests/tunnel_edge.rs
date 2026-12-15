//! Edge cases of the `[tunnel]` config and the rule matching, through the public API only.

use linkfuse_core::config::{BondingConfig, GamesConfig, TunnelConfig, TunnelMode, parse_tunnel_server};
use linkfuse_core::tunnel_rules::{normalize_app, normalize_domain};
use linkfuse_core::{Config, LiveRules, TunnelRules};
use std::sync::Arc;

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn rules(mode: TunnelMode, apps: &[&str], domains: &[&str]) -> TunnelRules {
    let cfg = TunnelConfig {
        mode,
        apps: apps.iter().map(|s| s.to_string()).collect(),
        domains: domains.iter().map(|s| s.to_string()).collect(),
        ..TunnelConfig::default()
    };
    TunnelRules::new(&cfg, &BondingConfig::default(), &GamesConfig::default())
}

fn label(n: usize) -> String {
    "a".repeat(n)
}

#[test]
fn wildcard_go_id_matches_below_but_not_apex_or_lookalikes() {
    let r = rules(TunnelMode::OnlyListed, &[], &["*.go.id"]);
    let d = |n: &str| r.wants_tunnel(None, Some(n));
    assert!(d("a.go.id"));
    assert!(d("x.y.go.id"));
    assert!(d("A.GO.ID."));
    assert!(!d("go.id"));
    assert!(!d("evilgo.id"));
    assert!(!d("a.go.id.evil.com"));
    assert!(!d("a.go.idx"));
    assert!(!d("id"));
    assert!(!d(""));
}

#[test]
fn empty_strings_never_match_and_never_panic() {
    for mode in [TunnelMode::OnlyListed, TunnelMode::AllExcept] {
        let r = rules(mode, &["discord.exe"], &["a.com", "*.b.com"]);
        let listed = mode == TunnelMode::OnlyListed;
        assert_eq!(r.wants_tunnel(Some(""), Some("")), !listed, "{mode:?}");
        assert_eq!(r.wants_tunnel(Some("\\"), Some(".")), !listed, "{mode:?}");
        assert_eq!(r.wants_tunnel(Some("C:\\"), Some("..")), !listed, "{mode:?}");
    }
    let empty = rules(TunnelMode::OnlyListed, &[], &[]);
    assert!(!empty.wants_tunnel(Some("x.exe"), Some("a.com")));
    let empty = rules(TunnelMode::AllExcept, &[], &[]);
    assert!(empty.wants_tunnel(Some("x.exe"), Some("a.com")));
}

#[test]
fn mixed_case_windows_path_and_odd_separators() {
    let r = rules(TunnelMode::OnlyListed, &["discord.exe"], &[]);
    let a = |p: &str| r.wants_tunnel(Some(p), None);
    assert!(a("C:\\USERS\\Me\\AppData\\Local\\DISCORD\\App-1\\DiScOrD.ExE"));
    assert!(a("c:/users/me/discord/discord.exe"));
    assert!(a("C:\\mixed/separators\\Discord.exe"));
    assert!(!a("C:\\discord.exe\\"), "a trailing separator means a folder");
    assert!(!a("discord.exe "), "a trailing space is a different name");
}

#[test]
fn domain_label_and_total_length_limits() {
    assert!(normalize_domain(&format!("{}.com", label(63))).is_ok());
    assert!(normalize_domain(&format!("{}.com", label(64))).is_err());
    assert!(normalize_domain(&format!("*.{}.com", label(63))).is_ok());
    assert!(normalize_domain(&format!("*.{}.com", label(64))).is_err());
    // Three 63-character labels, a filler label, and "com": 63*3 + 1 + n + 1 + 3 = 253.
    let l63 = label(63);
    let exact_253 = format!("{l63}.{l63}.{l63}.{}.com", label(57));
    assert_eq!(exact_253.len(), 253, "test setup");
    assert!(normalize_domain(&exact_253).is_ok());
    let over = format!("{l63}.{l63}.{l63}.{}.com", label(58));
    assert_eq!(over.len(), 254, "test setup");
    assert!(normalize_domain(&over).is_err());
    // A trailing dot is not counted.
    assert!(normalize_domain(&format!("{exact_253}.")).is_ok());
    // After "*." the base may be 253 long; the whole pattern then is 255.
    assert!(normalize_domain(&format!("*.{exact_253}")).is_ok());
}

#[test]
fn star_in_the_wrong_place_and_hyphens_and_idn() {
    for bad in [
        "a.*.com",
        "*a.com",
        "a*.com",
        "*.com",
        "*.*.com",
        "*",
        "**.a.com",
        "a.com.*",
        "*.*",
        "*..com",
        "*.a",
        "-a.com",
        "a-.com",
        "a.-com",
        "a.com-",
        "a.-b.com",
        "*.-a.com",
        "bücher.de",
        "例え.jp",
        "a b.com",
        "a_b.com",
        "a.com/path",
        "a.com:80",
        "http://a.com",
        "1.2.3.4",
        "a.1",
        "",
        ".",
        "..",
    ] {
        assert!(normalize_domain(bad).is_err(), "{bad:?} should be refused");
    }
    for ok in ["a.com", "*.a.com", "a-b.com", "xn--bcher-kva.de", "a.b.c.d.e", "1.example.com", "A.COM.", "*.A.Com."] {
        assert!(normalize_domain(ok).is_ok(), "{ok:?} should be accepted");
    }
    assert_eq!(normalize_domain("*.A.Com.").as_deref(), Ok("*.a.com"));
}

#[test]
fn app_name_edge_cases() {
    for bad in [
        "a\\b.exe",
        "a/b.exe",
        "c:a.exe",
        ".exe",
        ".EXE",
        "a.exe ",
        " a.exe",
        "a.exe\t",
        "a.exe\n",
        "a.exe.",
        "a.exe.bak",
        "a.EXE.txt",
        "",
        " ",
        "a.com",
        "a|b.exe",
        "a?.exe",
        "a*.exe",
    ] {
        assert!(normalize_app(bad).is_err(), "{bad:?} should be refused");
    }
    assert_eq!(normalize_app("Disc ord.EXE").as_deref(), Ok("disc ord.exe"));
    assert_eq!(normalize_app("A.EXE").as_deref(), Ok("a.exe"));
    assert!(normalize_app(&format!("{}.exe", label(251))).is_ok());
    assert!(normalize_app(&format!("{}.exe", label(252))).is_err());
}

fn from_lists(domains: &[String], apps: &[String]) -> Result<Config, linkfuse_core::config::ConfigError> {
    let q = |v: &[String]| v.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(",");
    Config::from_toml(&format!("[tunnel]\ndomains=[{}]\napps=[{}]", q(domains), q(apps)))
}

#[test]
fn entry_count_limits_and_duplicates() {
    let d = |n: usize| (0..n).map(|i| format!("d{i}.com")).collect::<Vec<_>>();
    let a = |n: usize| (0..n).map(|i| format!("a{i}.exe")).collect::<Vec<_>>();
    assert!(from_lists(&d(256), &a(256)).is_ok());
    let e = from_lists(&d(257), &[]).expect_err("257 domains").to_string();
    assert!(e.contains("tunnel.domains"), "{e}");
    let e = from_lists(&[], &a(257)).expect_err("257 apps").to_string();
    assert!(e.contains("tunnel.apps"), "{e}");
    // The limit counts what was written, before duplicates are removed (documented choice).
    let dup: Vec<String> = (0..300).map(|_| "same.com".to_string()).collect();
    assert!(from_lists(&dup, &[]).is_err());
    // Duplicates that differ only in case or trailing dot collapse; first order kept.
    let cfg = from_lists(
        &["B.com".into(), "a.com".into(), "b.com.".into(), "A.COM".into(), "*.c.com".into(), "*.C.com.".into()],
        &["Z.exe".into(), "y.exe".into(), "z.EXE".into()],
    )
    .expect("valid");
    assert_eq!(cfg.tunnel.domains, ["b.com", "a.com", "*.c.com"]);
    assert_eq!(cfg.tunnel.apps, ["z.exe", "y.exe"]);
    // An apex and its wildcard are different entries and both stay.
    let cfg = from_lists(&["go.id".into(), "*.go.id".into()], &[]).expect("valid");
    assert_eq!(cfg.tunnel.domains, ["go.id", "*.go.id"]);
}

#[test]
fn errors_name_the_entry_and_the_list() {
    let e = from_lists(&["ok.com".into(), "bad_one.com".into()], &[]).expect_err("bad").to_string();
    assert!(e.contains("tunnel.domains") && e.contains("bad_one.com"), "{e}");
    let e = from_lists(&[], &["ok.exe".into(), "notexe".into()]).expect_err("bad").to_string();
    assert!(e.contains("tunnel.apps") && e.contains("notexe"), "{e}");
    let e = from_lists(&["first_bad.com".into(), "second_bad.com".into()], &[]).expect_err("bad").to_string();
    assert!(e.contains("first_bad.com"), "{e}");
    let e = from_lists(&["x.com".into()], &["bad".into()]).expect_err("bad").to_string();
    assert!(e.contains("tunnel.apps") && e.contains("bad"), "{e}");
}

#[test]
fn server_and_key_validation() {
    let cfg = |extra: &str| Config::from_toml(&format!("[tunnel]\n{extra}"));
    assert!(cfg("server = \"[::1]:443\"").is_err());
    assert!(cfg("server = \"[2001:db8::1]:443\"").expect_err("v6").to_string().contains("IPv4"));
    assert!(cfg("server = \"203.0.113.7:0\"").is_err());
    assert!(cfg("server = \"203.0.113.7\"").is_err(), "no port in the file is an error");
    assert!(cfg("server = \"203.0.113.7:65536\"").is_err());
    assert!(cfg("server = \"203.0.113.7:1\"").is_ok());
    assert!(cfg("server = \"203.0.113.7:65535\"").is_ok());
    assert!(cfg("server = \"255.255.255.255:443\"").is_err());
    assert!(cfg("server = \"127.0.0.1:443\"").is_ok());
    assert!(cfg("server = 5").is_err());
    // Pairing parser.
    assert_eq!(parse_tunnel_server("203.0.113.7").expect("ok").port(), 443);
    assert!(parse_tunnel_server("2001:db8::1").is_err(), "bare IPv6 refused");
    assert!(parse_tunnel_server("::1").is_err());
    assert!(parse_tunnel_server("203.0.113.7:0").is_err());
    assert!(parse_tunnel_server("").is_err());
    assert!(parse_tunnel_server("203.0.113.7:").is_err());
    assert!(parse_tunnel_server("203.0.113.7:99999").is_err());
    // Keys: length and base64.
    assert!(cfg(&format!("server_key = \"{KEY}\"")).is_ok());
    for bad in [
        KEY[..43].to_string(),
        format!("{KEY}="),
        String::new(),
        "A".repeat(43) + "!",
        format!("{KEY}\\n"),
        "A".repeat(44),
    ] {
        let e = Config::from_toml(&format!("[tunnel]\nserver_key = \"{bad}\""));
        assert!(e.is_err(), "{bad:?} should be refused");
    }
    // Last group with unused bits set: core must agree with the wire crate either way.
    let odd = format!("{}B=", &KEY[..42]);
    assert_eq!(
        cfg(&format!("server_key = \"{odd}\"")).is_ok(),
        linkfuse_wire::keys::PublicKey::from_base64(&odd).is_ok(),
        "core and wire agree on {odd}"
    );
}

#[test]
fn live_rules_old_arc_stays_valid_and_concurrent_use_is_safe() {
    let live = Arc::new(LiveRules::new(rules(TunnelMode::All, &[], &[])));
    let old = live.get();
    live.replace(rules(TunnelMode::Off, &[], &[]));
    assert_eq!(old.mode(), TunnelMode::All);
    assert_eq!(live.get().mode(), TunnelMode::Off);
    assert!(!Arc::ptr_eq(&old, &live.get()));
    let same = (live.get(), live.get());
    assert!(Arc::ptr_eq(&same.0, &same.1), "get without replace shares one set");

    let mut handles = Vec::new();
    for t in 0..4 {
        let live = Arc::clone(&live);
        handles.push(std::thread::spawn(move || {
            for i in 0..2000 {
                if t % 2 == 0 {
                    let mode = if i % 2 == 0 { TunnelMode::OnlyListed } else { TunnelMode::AllExcept };
                    live.replace(rules(mode, &["a.exe"], &["*.go.id"]));
                } else {
                    let r = live.get();
                    let want = match r.mode() {
                        TunnelMode::OnlyListed => true,
                        TunnelMode::AllExcept => false,
                        _ => continue,
                    };
                    assert_eq!(r.wants_tunnel(Some("a.exe"), Some("x.go.id")), want);
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("no thread panicked");
    }
}
