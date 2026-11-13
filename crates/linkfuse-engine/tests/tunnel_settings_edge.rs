//! Edge cases of the `[tunnel]` settings editor, through the public API only. Files only in
//! temp folders.

use linkfuse_core::Config;
use linkfuse_core::config::TunnelMode;
use linkfuse_core::tunnel_rules::SUGGESTED_DIRECT_DOMAINS;
use linkfuse_engine::settings::{Settings, apply, apply_pairing, save_pairing};
use std::net::SocketAddr;

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn server() -> SocketAddr {
    SocketAddr::from(([203, 0, 113, 7], 443))
}

fn settings_of(text: &str) -> Settings {
    Settings::from_config(&Config::from_toml(text).expect("valid"))
}

#[test]
fn files_without_tunnel_stay_byte_identical_when_nothing_changes() {
    let example = include_str!("../../../linkfuse.example.toml").replace("\r\n", "\n");
    for text in [
        String::new(),
        "# only a comment\n".to_string(),
        "# c\n[links]\ndata_saver = \"off\" # x\n\n[proxy]\nsocks_listen = \"127.0.0.1:1080\"\n".to_string(),
        example.clone(),
    ] {
        let out = apply(&text, &settings_of(&text)).expect("apply");
        assert_eq!(out, text, "no [tunnel] section may appear");
    }
}

#[test]
fn unchanged_tunnel_with_odd_spelling_is_not_rewritten() {
    // Upper-case entries and a trailing dot are stored lower-case; they must not be rewritten.
    let text = "[tunnel]\nmode = \"only_listed\"\napps = [\"Discord.EXE\"]\ndomains = [\"KlikBCA.com.\", '*.Go.Id']\n";
    let out = apply(text, &settings_of(text)).expect("apply");
    assert_eq!(out, text);
}

#[test]
fn pairing_on_a_file_with_explicit_mode_off_keeps_off_and_list() {
    let text = "# top\n[tunnel]\nmode = \"off\"\n";
    let out = apply_pairing(text, server(), KEY).expect("pair");
    let cfg = Config::from_toml(&out).expect("valid");
    assert_eq!(cfg.tunnel.mode, TunnelMode::Off);
    assert!(cfg.tunnel.domains.is_empty(), "no list is invented when a mode is set: {out}");
    assert_eq!(cfg.tunnel.server, Some(server()));
    assert!(out.starts_with("# top\n"));
}

#[test]
fn pairing_with_an_empty_domains_list_and_no_mode() {
    let out = apply_pairing("[tunnel]\ndomains = []\napps = [\"a.exe\"]\n", server(), KEY).expect("pair");
    let cfg = Config::from_toml(&out).expect("valid");
    assert_eq!(cfg.tunnel.mode, TunnelMode::AllExcept);
    assert!(cfg.tunnel.domains.is_empty(), "an empty list is the user's choice: {out}");
    assert_eq!(cfg.tunnel.apps, ["a.exe"]);
}

#[test]
fn pairing_with_server_only_in_file_replaces_it_and_keeps_mode() {
    let text = "[tunnel]\nserver = \"198.51.100.1:443\"\nmode = \"all\"\n";
    let out = apply_pairing(text, server(), KEY).expect("pair");
    let cfg = Config::from_toml(&out).expect("valid");
    assert_eq!(cfg.tunnel.mode, TunnelMode::All);
    assert_eq!(cfg.tunnel.server, Some(server()));
    assert_eq!(out.matches("server =").count(), 1, "{out}");
}

#[test]
fn pairing_on_copied_example_keeps_every_comment() {
    let example = include_str!("../../../linkfuse.example.toml").replace("\r\n", "\n");
    let out = apply_pairing(&example, server(), KEY).expect("pair");
    for line in example.lines().filter(|l| l.trim_start().starts_with('#')) {
        assert!(out.contains(line), "comment lost: {line}");
    }
    let cfg = Config::from_toml(&out).expect("valid");
    assert_eq!(cfg.tunnel.domains, SUGGESTED_DIRECT_DOMAINS);
    assert_eq!(cfg.tunnel.mode, TunnelMode::AllExcept);
}

#[test]
fn pairing_refuses_bad_input_without_output() {
    assert!(apply_pairing("", SocketAddr::from(([203, 0, 113, 7], 0)), KEY).is_err(), "port 0");
    let v6: SocketAddr = "[2001:db8::1]:443".parse().expect("addr");
    assert!(apply_pairing("", v6, KEY).is_err(), "IPv6");
    assert!(apply_pairing("", server(), &KEY[..43]).is_err(), "short key");
    assert!(apply_pairing("[tunnel]\nmode = \"bogus\"", server(), KEY).is_err(), "bad existing file");
}

#[test]
fn save_pairing_writes_backup_of_previous_and_creates_missing_file() {
    let dir = std::env::temp_dir().join(format!("linkfuse-tester-pair-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("linkfuse.toml");
    let original = "# mine\n[tunnel]\nmode = \"all\"\n";
    std::fs::write(&path, original).expect("write");
    save_pairing(&path, server(), KEY).expect("save");
    let bak = std::fs::read_to_string(dir.join("linkfuse.toml.bak")).expect("bak");
    assert_eq!(bak, original, "the .bak holds the previous file");
    let now = std::fs::read_to_string(&path).expect("read");
    assert!(now.starts_with("# mine\n") && now.contains("mode = \"all\""), "{now}");
    assert!(now.contains(KEY));
    // A refused pairing leaves the file untouched.
    assert!(save_pairing(&path, server(), "bad").is_err());
    assert_eq!(std::fs::read_to_string(&path).expect("read"), now);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clearing_everything_on_a_file_without_tunnel_adds_nothing() {
    let text = "# c\n";
    let mut s = settings_of(text);
    s.tunnel_server = None;
    s.tunnel_server_key = None;
    assert_eq!(apply(text, &s).expect("apply"), text);
}

#[test]
fn removing_the_last_list_entries_keeps_the_table_and_comments() {
    let text = "[tunnel]\n# my list\ndomains = [\"a.com\"] # note\nmode = \"only_listed\"\n";
    let mut s = settings_of(text);
    s.tunnel_domains.clear();
    let out = apply(text, &s).expect("apply");
    assert!(out.contains("# my list") && out.contains("domains = []") && out.contains("# note"), "{out}");
    assert!(out.contains("mode = \"only_listed\""));
}

#[test]
fn tunnel_given_as_dotted_keys_or_inline_table_still_edits() {
    for text in [
        "tunnel.mode = \"all\"\n",
        "tunnel = { mode = \"all\", domains = [\"a.com\"] }\n",
    ] {
        let mut s = settings_of(text);
        s.tunnel_mode = TunnelMode::OnlyListed;
        let out = apply(text, &s).expect("apply");
        assert_eq!(Config::from_toml(&out).expect("valid").tunnel.mode, TunnelMode::OnlyListed, "{out}");
    }
}

