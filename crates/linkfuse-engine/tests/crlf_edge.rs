//! Task 16a: the settings editor keeps a file's line endings. Edge cases through the public API
//! only; files only in temp folders (never the real %APPDATA%).

use linkfuse_core::Config;
use linkfuse_core::config::TunnelMode;
use linkfuse_engine::settings::{Settings, apply, apply_pairing, load, move_cap, save, save_pairing};
use std::net::SocketAddr;
use std::path::PathBuf;

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn server() -> SocketAddr {
    SocketAddr::from(([203, 0, 113, 7], 443))
}

fn settings_of(text: &str) -> Settings {
    Settings::from_config(&Config::from_toml(text).expect("valid"))
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("linkfuse-tester-crlf-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

const LF: &str = "# mine\n\n[links.data_caps]\n# phone\n\"Ethernet 3\" = 1024 # mobile\n\n[proxy]\nsocks_listen = \"127.0.0.1:1080\" # keep\n";

fn crlf(s: &str) -> String {
    s.replace('\n', "\r\n")
}

/// No bare LF anywhere.
fn only_crlf(s: &str) -> bool {
    !s.replace("\r\n", "").contains('\n')
}

#[test]
fn crlf_without_a_final_newline_gets_a_closing_crlf_and_nothing_else() {
    // toml_edit ends the last line (also for an LF file: pre-existing, harmless). The text is
    // the same apart from that, and the new ending is CRLF, not a bare LF.
    let text = crlf(LF).trim_end().to_string();
    assert!(!text.ends_with('\n'));
    let out = apply(&text, &settings_of(&text)).expect("apply");
    assert_eq!(out, format!("{text}\r\n"));
    let lf = LF.trim_end();
    assert_eq!(apply(lf, &settings_of(lf)).expect("apply"), format!("{lf}\n"), "same for LF");
}

#[test]
fn crlf_without_a_final_newline_keeps_crlf_when_a_value_changes() {
    let text = crlf(LF).trim_end().to_string();
    let mut s = settings_of(&text);
    s.tunnel_mode = TunnelMode::All;
    s.tunnel_server = Some(server());
    s.tunnel_server_key = Some(KEY.to_string());
    let out = apply(&text, &s).expect("apply");
    assert_ne!(out, text);
    assert!(only_crlf(&out), "{out:?}");
    assert!(out.contains("[tunnel]\r\n"), "{out:?}");
    Config::from_toml(&out).expect("still valid");
}

#[test]
fn a_file_with_one_line_only_and_crlf_keeps_it() {
    let text = "# only a comment\r\n";
    assert_eq!(apply(text, &settings_of(text)).expect("apply"), text);
    let mut s = settings_of(text);
    s.tunnel_mode = TunnelMode::All;
    let out = apply(text, &s).expect("apply");
    assert!(out.starts_with(text) && only_crlf(&out), "{out:?}");
}

#[test]
fn a_file_with_no_line_break_at_all_stays_lf() {
    let text = "# only a comment";
    let mut s = settings_of(text);
    s.tunnel_mode = TunnelMode::All;
    let out = apply(text, &s).expect("apply");
    assert!(!out.contains('\r'), "{out:?}");
}

#[test]
fn mixed_endings_follow_the_first_line() {
    // The first line decides. A CRLF-first file with a stray LF line comes out all CRLF, an
    // LF-first file with a stray CRLF line all LF, even when no setting changed (so such a mixed
    // file is not byte for byte the same; only a file with one ending is).
    let text = "# mine\r\n[proxy]\nsocks_listen = \"127.0.0.1:1080\"\r\n";
    let out = apply(text, &settings_of(text)).expect("apply");
    assert_eq!(out, "# mine\r\n[proxy]\r\nsocks_listen = \"127.0.0.1:1080\"\r\n", "{out:?}");
    let text = "# mine\n[proxy]\r\nsocks_listen = \"127.0.0.1:1080\"\n";
    let out = apply(text, &settings_of(text)).expect("apply");
    assert_eq!(out, "# mine\n[proxy]\nsocks_listen = \"127.0.0.1:1080\"\n", "{out:?}");
}

#[test]
fn a_crlf_first_file_with_a_stray_lf_line_gets_crlf_everywhere_on_a_change() {
    let text = "# mine\r\n[proxy]\nsocks_listen = \"127.0.0.1:1080\"\r\n";
    let mut s = settings_of(text);
    s.tunnel_mode = TunnelMode::All;
    let out = apply(text, &s).expect("apply");
    assert!(only_crlf(&out), "{out:?}");
    assert!(!out.contains("\r\r"), "{out:?}");
    Config::from_toml(&out).expect("valid");
}

#[test]
fn crlf_is_not_doubled() {
    let text = crlf(LF);
    let mut s = settings_of(&text);
    s.tunnel_mode = TunnelMode::All;
    let out = apply(&text, &s).expect("apply");
    assert!(!out.contains("\r\r"), "{out:?}");
    let again = apply(&out, &s).expect("apply again");
    assert_eq!(again, out, "applying the same settings twice changes nothing");
}

#[test]
fn pairing_keeps_crlf_and_a_pairing_on_lf_stays_lf() {
    let text = crlf(LF);
    let out = apply_pairing(&text, server(), KEY).expect("pair");
    assert!(only_crlf(&out) && out.contains("[tunnel]\r\n"), "{out:?}");
    assert!(out.starts_with("# mine\r\n\r\n"), "{out:?}");
    let cfg = Config::from_toml(&out).expect("valid");
    assert_eq!(cfg.tunnel.server, Some(server()));
    let lf = apply_pairing(LF, server(), KEY).expect("pair");
    assert!(!lf.contains('\r'), "{lf:?}");
    assert_eq!(out, crlf(&lf), "the same edit, only with CRLF");
}

#[test]
fn save_and_save_pairing_keep_crlf_and_the_backup_is_the_original_bytes() {
    let dir = temp("save");
    let path = dir.join("linkfuse.toml");
    let original = crlf(LF);
    std::fs::write(&path, &original).expect("write");
    let mut s = settings_of(&original);
    s.tunnel_mode = TunnelMode::All;
    save(&path, &s).expect("save");
    let now = String::from_utf8(std::fs::read(&path).expect("read")).expect("utf8");
    assert!(only_crlf(&now) && now.contains("mode = \"all\""), "{now:?}");
    assert_eq!(std::fs::read(dir.join("linkfuse.toml.bak")).expect("bak"), original.as_bytes());

    save_pairing(&path, server(), KEY).expect("pair");
    let now = std::fs::read_to_string(&path).expect("read");
    assert!(only_crlf(&now) && now.contains(KEY), "{now:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_new_file_made_by_save_is_lf() {
    let dir = temp("newfile");
    let path = dir.join("linkfuse.toml");
    let mut s = settings_of("");
    s.tunnel_mode = TunnelMode::All;
    save(&path, &s).expect("save");
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(!text.contains('\r'), "{text:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn move_cap_keeps_crlf_without_a_final_newline() {
    let dir = temp("movecap-nonl");
    let path = dir.join("linkfuse.toml");
    let text = crlf(LF).trim_end().to_string();
    std::fs::write(&path, &text).expect("write");
    assert!(move_cap(&path, "ethernet 3", "Ethernet 4").expect("move"));
    let out = std::fs::read_to_string(&path).expect("read");
    // The last line gets its CRLF (see `crlf_without_a_final_newline_gets_a_closing_crlf...`).
    assert_eq!(out, format!("{}\r\n", text.replace("Ethernet 3", "Ethernet 4")), "{out:?}");
    assert_eq!(std::fs::read(dir.join("linkfuse.toml.bak")).expect("bak"), text.as_bytes());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn move_cap_with_a_stray_lf_line_gives_crlf_everywhere() {
    let dir = temp("movecap-mixed");
    let path = dir.join("linkfuse.toml");
    let text = "# mine\r\n[links.data_caps]\n\"Ethernet 3\" = 1024\r\n";
    std::fs::write(&path, text).expect("write");
    assert!(move_cap(&path, "Ethernet 3", "Ethernet 4").expect("move"));
    let out = std::fs::read_to_string(&path).expect("read");
    assert!(only_crlf(&out) && out.contains("\"Ethernet 4\" = 1024"), "{out:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn move_cap_through_the_plain_way_keeps_crlf() {
    // An inline table: the key can't be renamed in place, so the settings are applied instead.
    let dir = temp("movecap-inline");
    let path = dir.join("linkfuse.toml");
    let text = "# mine\r\n[links]\r\ndata_caps = { \"Ethernet 3\" = 1024 }\r\n";
    std::fs::write(&path, text).expect("write");
    assert!(move_cap(&path, "Ethernet 3", "Ethernet 4").expect("move"));
    let out = std::fs::read_to_string(&path).expect("read");
    assert!(only_crlf(&out), "{out:?}");
    let s = load(&path).expect("load").expect("present");
    assert!(s.data_caps.keys().any(|k| k == "Ethernet 4") && s.data_caps.len() == 1, "{out:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn move_cap_that_does_nothing_leaves_a_crlf_file_untouched() {
    let dir = temp("movecap-noop");
    let path = dir.join("linkfuse.toml");
    let text = crlf(LF);
    std::fs::write(&path, &text).expect("write");
    assert!(!move_cap(&path, "No Such Adapter", "Ethernet 4").expect("move"));
    assert_eq!(std::fs::read(&path).expect("read"), text.as_bytes());
    assert!(!dir.join("linkfuse.toml.bak").exists(), "no backup for no change");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn move_cap_on_an_lf_file_stays_lf() {
    let dir = temp("movecap-lf");
    let path = dir.join("linkfuse.toml");
    std::fs::write(&path, LF).expect("write");
    assert!(move_cap(&path, "Ethernet 3", "Ethernet 4").expect("move"));
    let out = std::fs::read_to_string(&path).expect("read");
    assert_eq!(out, LF.replace("Ethernet 3", "Ethernet 4"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_shipped_example_file_keeps_crlf_when_saved() {
    // The example file as a Windows editor writes it.
    let example = crlf(&include_str!("../../../linkfuse.example.toml").replace("\r\n", "\n"));
    assert_eq!(apply(&example, &settings_of(&example)).expect("apply"), example);
    let out = apply_pairing(&example, server(), KEY).expect("pair");
    assert!(only_crlf(&out) && !out.contains("\r\r"));
}
