//! The command line of `linkfuse-server`.

use std::path::PathBuf;

use linkfuse_wire::keys::PublicKey;

use crate::config::DEFAULT_CONFIG_PATH;

pub const USAGE: &str = "\
Usage:
  linkfuse-server init [--config <path>] [--force]
      Makes the server's key and, if missing, the config file. Prints the public key.
      --force replaces an existing key (the PC must then be paired again).
  linkfuse-server public-key [--config <path>]
      Prints the server's public key.
  linkfuse-server set-client <PC public key> [--config <path>]
      Sets the one PC that may connect.
  linkfuse-server check-config [--config <path>]
      Checks the config file and prints the settings in effect (not the keys).
  linkfuse-server run [--config <path>] [--debug]
      Runs the server (systemd starts this).
  linkfuse-server version
      Prints the version.

The config file is /etc/linkfuse/server.toml unless --config says otherwise.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Init { config: PathBuf, force: bool },
    PublicKey { config: PathBuf },
    CheckConfig { config: PathBuf },
    SetClient { config: PathBuf, key: PublicKey },
    Run { config: PathBuf, debug: bool },
    Version,
    Help,
}

/// Reads the arguments after the program name.
pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        return Ok(Command::Help);
    };
    let mut config = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut force = false;
    let mut debug = false;
    let mut positional: Vec<String> = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                let path = args
                    .next()
                    .ok_or_else(|| "--config needs a path".to_string())?;
                config = PathBuf::from(path);
            }
            "--force" if command == "init" => force = true,
            "--debug" if command == "run" => debug = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option {}", shorten(other)));
            }
            _ => positional.push(arg),
        }
    }
    let no_more = |positional: &[String]| match positional.first() {
        Some(extra) => Err(format!("unexpected argument {}", shorten(extra))),
        None => Ok(()),
    };
    match command.as_str() {
        "init" => {
            no_more(&positional)?;
            Ok(Command::Init { config, force })
        }
        "public-key" => {
            no_more(&positional)?;
            Ok(Command::PublicKey { config })
        }
        "set-client" => {
            let [key] = positional.as_slice() else {
                return Err("set-client needs exactly one key".to_string());
            };
            let key = PublicKey::from_base64(key)
                .map_err(|e| format!("that is not a valid key: {e}"))?;
            Ok(Command::SetClient { config, key })
        }
        "check-config" => {
            no_more(&positional)?;
            Ok(Command::CheckConfig { config })
        }
        "run" => {
            no_more(&positional)?;
            Ok(Command::Run { config, debug })
        }
        "version" | "--version" | "-V" => {
            no_more(&positional)?;
            Ok(Command::Version)
        }
        "help" | "--help" | "-h" => Ok(Command::Help),
        other => Err(format!("unknown command {}", shorten(other))),
    }
}

/// At most 40 characters of an argument, for error messages.
fn shorten(s: &str) -> String {
    s.chars().take(40).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(|s| s.to_string()))
    }

    const KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

    #[test]
    fn version_parses() {
        for a in ["version", "--version", "-V"] {
            assert_eq!(p(&[a]), Ok(Command::Version));
        }
        assert!(p(&["version", "extra"]).is_err());
    }

    #[test]
    fn commands_parse() {
        let default = PathBuf::from(DEFAULT_CONFIG_PATH);
        assert_eq!(p(&[]), Ok(Command::Help));
        assert_eq!(p(&["--help"]), Ok(Command::Help));
        assert_eq!(
            p(&["init"]),
            Ok(Command::Init { config: default.clone(), force: false })
        );
        assert_eq!(
            p(&["init", "--force", "--config", "/tmp/s.toml"]),
            Ok(Command::Init { config: PathBuf::from("/tmp/s.toml"), force: true })
        );
        assert_eq!(
            p(&["public-key"]),
            Ok(Command::PublicKey { config: default.clone() })
        );
        assert_eq!(
            p(&["check-config", "--config", "/c.toml"]),
            Ok(Command::CheckConfig { config: PathBuf::from("/c.toml") })
        );
        assert_eq!(
            p(&["set-client", KEY]),
            Ok(Command::SetClient { config: default.clone(), key: PublicKey([7; 32]) })
        );
        assert_eq!(
            p(&["run", "--config", "/x.toml", "--debug"]),
            Ok(Command::Run { config: PathBuf::from("/x.toml"), debug: true })
        );
    }

    #[test]
    fn bad_command_lines_are_refused() {
        for args in [
            &["nope"][..],
            &["init", "extra"],
            &["init", "--debug"],
            &["run", "--force"],
            &["run", "--config"],
            &["set-client"],
            &["set-client", KEY, KEY],
            &["set-client", "not-a-key"],
            &["public-key", "--what"],
            &["check-config", "extra"],
            &["check-config", "--force"],
        ] {
            assert!(p(args).is_err(), "{args:?}");
        }
    }
}
