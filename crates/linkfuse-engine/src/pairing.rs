//! Checks for what the user types when pairing this PC with a tunnel server: the server's
//! address and its public key. Shared by `linkfuse server pair` and the window's Tunnel card,
//! so both accept and refuse the same answers with the same messages.

use std::net::SocketAddr;

use linkfuse_core::config::parse_tunnel_server;
use linkfuse_wire::keys::KeyError;

pub use linkfuse_wire::keys::PublicKey;

/// A server address typed by the user: `ip` or `ip:port`, IPv4 only, port 443 by default.
pub fn check_server_address(text: &str) -> Result<SocketAddr, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("no address given".into());
    }
    parse_tunnel_server(text)
}

/// The server's public key as pasted by the user (spaces around it are ignored). `own` is this
/// PC's public key: pasting it by mistake is refused.
pub fn check_server_key(text: &str, own: &PublicKey) -> Result<PublicKey, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("no key given".into());
    }
    let key = PublicKey::from_base64(text).map_err(|e| match e {
        KeyError::WrongLength => {
            format!("that is not a public key: it must be 44 characters (32 bytes), this is {}", text.chars().count())
        }
        _ => "that is not a public key: it must be 44 characters of base64, as the server's install script prints it"
            .into(),
    })?;
    if key == *own {
        return Err("that is this PC's own public key. Paste the server's key (printed by its install script)".into());
    }
    Ok(key)
}

/// A short, recognisable part of a public key: its first 8 base64 characters and "…". Safe
/// for logs and messages.
pub fn fingerprint(key: &PublicKey) -> String {
    let text = key.to_base64();
    format!("{}…", text.get(..8).unwrap_or(&text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> PublicKey {
        PublicKey([b; 32])
    }

    // These are the checks and texts `linkfuse server pair` had before they moved here: the CLI
    // and the window must keep giving the same answers.

    #[test]
    fn address_answers_and_texts_are_the_ones_the_cli_had() {
        assert_eq!(check_server_address("203.0.113.7").map(|a| a.to_string()).as_deref(), Ok("203.0.113.7:443"));
        assert_eq!(check_server_address(" \t203.0.113.7:8443\r\n").map(|a| a.to_string()).as_deref(), Ok("203.0.113.7:8443"));
        assert_eq!(check_server_address(""), Err("no address given".to_string()));
        assert_eq!(check_server_address(" \t\r\n"), Err("no address given".to_string()));
        assert_eq!(
            check_server_address("server.example.com"),
            Err("\"server.example.com\" is not an IPv4 address or ip:port".to_string())
        );
        // The text is trimmed before it is quoted.
        assert_eq!(check_server_address("  nope \n"), Err("\"nope\" is not an IPv4 address or ip:port".to_string()));
        for v6 in ["2001:db8::1", "[2001:db8::1]:443", "[::1]:443", "::1"] {
            let e = check_server_address(v6).expect_err(v6);
            assert!(e.contains("IPv4"), "{v6}: {e}");
        }
        for odd in ["0.0.0.0", "0.0.0.0:443", "224.0.0.1", "239.255.255.250:443", "255.255.255.255"] {
            let e = check_server_address(odd).expect_err(odd);
            assert!(e.contains("not a normal unicast IPv4 address"), "{odd}: {e}");
        }
        assert!(check_server_address("203.0.113.7:0").expect_err("port 0").contains("port 0"));
        for bad in ["203.0.113.7:65536", "203.0.113.7:", "203.0.113.7:80:80", "1.2.3", "256.1.1.1", ":443"] {
            assert!(check_server_address(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn key_answers_and_texts_are_the_ones_the_cli_had() {
        let own = key(3);
        let server = key(4);
        let text = server.to_base64();
        assert_eq!(check_server_key(&text, &own), Ok(server));
        assert_eq!(check_server_key(&format!(" \t{text}\r\n"), &own), Ok(server));
        assert_eq!(check_server_key("", &own), Err("no key given".to_string()));
        assert_eq!(check_server_key("  ", &own), Err("no key given".to_string()));
        // Wrong length: says how many characters were typed (characters, not bytes).
        assert_eq!(
            check_server_key(&text[..40], &own),
            Err("that is not a public key: it must be 44 characters (32 bytes), this is 40".to_string())
        );
        assert_eq!(
            check_server_key(&format!("{text}A"), &own),
            Err("that is not a public key: it must be 44 characters (32 bytes), this is 45".to_string())
        );
        let bad_base64 = "that is not a public key: it must be 44 characters of base64, as the server's install script prints it";
        assert_eq!(check_server_key(&format!("!{}", &text[1..]), &own), Err(bad_base64.to_string()));
        assert_eq!(check_server_key(&"\u{e9}".repeat(44), &own), Err(bad_base64.to_string()));
        assert_eq!(check_server_key(&"\u{e9}".repeat(30), &own), Err(bad_base64.to_string()));
        // Plain base64 characters of the wrong length: counted as characters.
        assert!(check_server_key(&"A".repeat(30), &own).expect_err("short").ends_with("this is 30"));
        // An inner space: not a key (44 chars, but not base64).
        assert!(check_server_key(&format!("{} {}", &text[..20], &text[21..]), &own).is_err());
        // Right length but not canonical base64 (stray bits in the padding).
        assert!(check_server_key("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwd=", &own).is_err());
        // This PC's own key pasted by mistake, also with spaces around it.
        assert_eq!(
            check_server_key(&format!(" {} ", own.to_base64()), &own),
            Err("that is this PC's own public key. Paste the server's key (printed by its install script)".to_string())
        );
    }

    #[test]
    fn a_huge_answer_is_refused_quickly_and_without_panic() {
        let own = key(3);
        assert!(check_server_key(&"A".repeat(1_000_000), &own).is_err());
        assert!(check_server_address(&"9".repeat(1_000_000)).is_err());
        for odd in ["\u{feff}203.0.113.4", "203.0.113.4\u{200b}", "\u{ff12}03.0.113.4", "203.0.113.4\0"] {
            assert!(check_server_address(odd).is_err(), "{odd:?}");
        }
    }

    #[test]
    fn a_fingerprint_is_the_first_eight_characters() {
        let k = key(7);
        assert_eq!(k.to_base64(), "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=");
        assert_eq!(fingerprint(&k), "BwcHBwcH…");
    }
}
