//! Config edge cases from the outside (public API only). Platform-neutral; temp dirs only.

use std::fs;
use std::path::PathBuf;

use linkfuse_server::config::{self, ConfigError, DEFAULT_CONFIG_TEXT, parse};
use linkfuse_wire::keys::PublicKey;

const KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("linkfuse-server-tester-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

#[test]
fn missing_fields_take_defaults_and_client_key_stays_none() {
    let cfg = parse("tun_name = \"x1\"\n").expect("partial config");
    assert_eq!(cfg.tun_name, "x1");
    assert_eq!(cfg.listen.port(), 443);
    assert!(cfg.client_key.is_none());
    assert_eq!(cfg.tun_prefix, 30);
}

#[test]
fn unknown_keys_and_tables_are_refused_even_next_to_good_ones() {
    for text in [
        "listen = \"0.0.0.0:443\"\nlisten_port = 443\n",
        "Listen = \"0.0.0.0:443\"\n",
        "[extra]\na = 1\n",
        "client-key = \"x\"\n",
    ] {
        assert!(matches!(parse(text), Err(ConfigError::UnknownKey(_))), "{text:?}");
    }
    // A duplicate key is a TOML error, not silently the last value.
    assert!(matches!(
        parse("tun_name = \"a\"\ntun_name = \"b\"\n"),
        Err(ConfigError::Toml(_))
    ));
}

#[test]
fn listen_needs_an_ipv4_address_and_a_port() {
    for bad in [
        "0.0.0.0",
        ":443",
        "443",
        "localhost:443",
        "0.0.0.0:",
        "[::1]:443",
        " 0.0.0.0:443",
        "0.0.0.0:443 ",
        "",
    ] {
        let r = parse(&format!("listen = \"{bad}\"\n"));
        assert!(matches!(r, Err(ConfigError::BadListen)), "{bad:?}: {r:?}");
    }
    assert!(matches!(parse("listen = 443\n"), Err(ConfigError::NotText("listen"))));
}

#[test]
fn client_key_whitespace_and_length_variants_are_refused() {
    let bad = [
        String::new(),
        format!("\\t{KEY}"),
        format!("{KEY}\\n"),
        format!("{} {}", &KEY[..20], &KEY[20..]),
        // 31 and 33 bytes (valid base64, wrong length)
        "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==".to_string(),
        "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==".to_string(),
        KEY.repeat(2),
    ];
    for b in bad {
        let r = parse(&format!("client_key = \"{b}\"\n"));
        assert!(matches!(r, Err(ConfigError::BadClientKey(_))), "{b:?}: {r:?}");
    }
}

#[test]
fn tun_address_must_be_a_usable_30_or_wider_and_not_overlap_the_client_net() {
    type Expected = fn(&ConfigError) -> bool;
    let bad_addr: Expected = |e| matches!(e, ConfigError::BadTunAddress);
    let overlap: Expected = |e| matches!(e, ConfigError::TunOverlapsClient);
    for (addr, want) in [
        ("10.66.0.1/32", bad_addr),
        ("10.66.0.1/0", bad_addr),
        ("10.66.0.1/031", bad_addr),
        ("10.66.0.1/", bad_addr),
        ("10.66.0.1/ 30", bad_addr),
        ("10.66.0.1/-1", bad_addr),
        ("10.66.0.3/30", bad_addr),
        ("10.66.0.0/30", bad_addr),
        ("10.66.0.1", bad_addr),
        ("::1/30", bad_addr),
        ("10.66.0.1/30/1", bad_addr),
        ("198.18.0.1/30", overlap),
        ("198.18.0.2/30", overlap),
        ("198.18.0.5/16", overlap),
        ("198.18.5.1/15", overlap),
        ("130.0.0.1/1", overlap),
    ] {
        match parse(&format!("tun_address = \"{addr}\"\n")) {
            Err(e) => assert!(want(&e), "{addr}: wrong error {e:?}"),
            Ok(c) => panic!("{addr} accepted: {c:?}"),
        }
    }
    for ok in ["10.66.0.2/30", "198.18.0.5/30", "198.19.0.1/16", "10.0.0.1/8", "172.16.9.1/29"] {
        assert!(parse(&format!("tun_address = \"{ok}\"\n")).is_ok(), "{ok}");
    }
}

#[test]
fn set_client_writes_the_new_key_and_keeps_the_rest_of_the_file() {
    let dir = temp_dir("setclient");
    let path = dir.join("server.toml");
    let original = "# my notes\nlisten = \"0.0.0.0:8443\"  # custom port\nkey_file = \"/srv/k\"\ntun_name = \"tt0\"\ntun_address = \"10.9.0.1/29\"\n";
    fs::write(&path, original).expect("write");
    // Mode 0640, as the installer leaves it, whatever the umask. `config::read` doesn't check
    // the owner or mode. The daemon does that at start, with `config::check_safe_location`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("chmod");
    }
    let before = config::read(&path).expect("valid");
    assert!(before.client_key.is_none());

    let new_key = PublicKey([5; 32]);
    let text = config::read_text(&path).expect("text");
    let edited = config::with_client_key(&text, &new_key).expect("edit");
    config::replace(&path, &edited).expect("replace");

    let after = config::read(&path).expect("valid after");
    assert_eq!(after.client_key, Some(new_key));
    assert_eq!(after.listen, before.listen);
    assert_eq!(after.key_file, before.key_file);
    assert_eq!(after.tun_name, before.tun_name);
    assert_eq!(
        (after.tun_address, after.tun_prefix),
        (before.tun_address, before.tun_prefix)
    );
    let on_disk = fs::read_to_string(&path).expect("read");
    assert!(on_disk.contains("# my notes") && on_disk.contains("# custom port"));
    // A second set-client replaces, never duplicates.
    let again = config::with_client_key(&on_disk, &PublicKey([6; 32])).expect("edit2");
    assert_eq!(again.matches("client_key").count(), 1);
    assert_eq!(parse(&again).expect("valid").client_key, Some(PublicKey([6; 32])));
    // No leftover temp file.
    let names: Vec<_> = fs::read_dir(&dir)
        .expect("dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn set_client_on_a_broken_or_missing_config_changes_nothing() {
    let dir = temp_dir("setclient-bad");
    let path = dir.join("server.toml");
    assert!(config::replace(&path, "x").is_err(), "replace must not create a missing file");
    assert!(!path.exists());
    fs::write(&path, "bogus = 1\n").expect("write");
    assert!(config::with_client_key("bogus = 1\n", &PublicKey([1; 32])).is_err());
    assert_eq!(fs::read_to_string(&path).expect("read"), "bogus = 1\n");
    assert!(config::with_client_key(DEFAULT_CONFIG_TEXT, &PublicKey([1; 32])).is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn listen_port_zero_is_refused_and_the_port_range_edges_work() {
    for bad in ["0.0.0.0:0", "127.0.0.1:0", "0.0.0.0:00", "0.0.0.0:65536", "0.0.0.0:-1", "0.0.0.0:+0"] {
        let r = parse(&format!("listen = \"{bad}\"\n"));
        assert!(matches!(r, Err(ConfigError::BadListen)), "{bad:?}: {r:?}");
    }
    assert_eq!(parse("listen = \"0.0.0.0:1\"\n").expect("port 1").listen.port(), 1);
    assert_eq!(parse("listen = \"0.0.0.0:65535\"\n").expect("port 65535").listen.port(), 65535);
}

#[test]
fn owner_and_mode_check_covers_every_write_bit() {
    use linkfuse_server::config::is_safe_owner_and_mode;
    for mode in [0o020, 0o002, 0o022, 0o777, 0o2775, 0o100_666] {
        assert!(!is_safe_owner_and_mode(0, mode), "{mode:o}");
    }
    for uid in [1, 1000, u32::MAX] {
        assert!(!is_safe_owner_and_mode(uid, 0o600), "{uid}");
    }
    for mode in [0o000, 0o400, 0o444, 0o640, 0o755, 0o4755] {
        assert!(is_safe_owner_and_mode(0, mode), "{mode:o}");
    }
}

#[test]
fn key_file_with_control_characters_is_refused() {
    for bad in [r"/etc/a\nb", r"/etc/a\tb", r"/etc/a\u0000b"] {
        let r = parse(&format!("key_file = \"{bad}\"\n"));
        assert!(matches!(r, Err(ConfigError::BadKeyFile)), "{bad:?}: {r:?}");
    }
}
