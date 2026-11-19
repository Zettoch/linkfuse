//! The server's config file, `/etc/linkfuse/server.toml`.
//!
//! Every key is optional except that `run` needs `client_key`. Unknown keys are refused, so a
//! typo is never silently ignored. Example:
//!
//! ```toml
//! listen = "0.0.0.0:443"
//! key_file = "/etc/linkfuse/server.key"
//! client_key = "<the PC's public key, base64>"
//! tun_name = "lf0"
//! tun_address = "10.66.0.1/30"
//! ```

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};

use linkfuse_wire::keys::{KeyError, PublicKey};
use toml_edit::{DocumentMut, Item, Value};

use crate::{DEFAULT_CLIENT_INNER, Ipv4Net};

/// Where the config file is unless `--config` says otherwise.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/linkfuse/server.toml";

/// A bigger config file is refused.
pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// The config file that `init` writes when there is none. The PC's key is added later with
/// `set-client`.
pub const DEFAULT_CONFIG_TEXT: &str = r#"# LinkFuse server settings. See docs/server.md.

# The UDP address and port the server listens on. IPv4 only.
listen = "0.0.0.0:443"

# The server's private key. Made by "linkfuse-server init". Keep it secret.
key_file = "/etc/linkfuse/server.key"

# The PC's public key. Set it with: sudo linkfuse-server set-client <key>
# client_key = ""

# The tunnel's network device and its address on the server side.
tun_name = "lf0"
tun_address = "10.66.0.1/30"
"#;

/// The settings, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub listen: SocketAddrV4,
    pub key_file: PathBuf,
    /// `None` until the PC is paired with `set-client`.
    pub client_key: Option<PublicKey>,
    pub tun_name: String,
    pub tun_address: Ipv4Addr,
    pub tun_prefix: u8,
}

/// Why the config was refused. The messages never contain key material.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not read the config file: {0}")]
    Io(#[from] io::Error),
    #[error("the config file is bigger than {MAX_CONFIG_BYTES} bytes")]
    TooBig,
    #[error("the config file is not valid TOML: {0}")]
    Toml(String),
    #[error("unknown setting \"{0}\"")]
    UnknownKey(String),
    #[error("\"{0}\" must be a text value in quotes")]
    NotText(&'static str),
    #[error("\"listen\" must be an IPv4 address and a port from 1 to 65535, like \"0.0.0.0:443\"")]
    BadListen,
    #[error("\"key_file\" must be an absolute path, like \"/etc/linkfuse/server.key\"")]
    BadKeyFile,
    #[error("\"client_key\" is not a valid key: {0}")]
    BadClientKey(KeyError),
    #[error(
        "\"tun_name\" must be 1 to 15 letters, digits, '_' or '-', and must not start with '-'"
    )]
    BadTunName,
    #[error("\"tun_address\" must be an IPv4 address with a prefix of 1 to 30, like \"10.66.0.1/30\"")]
    BadTunAddress,
    #[error("\"tun_address\" overlaps the PC's tunnel addresses (198.18.0.0/30)")]
    TunOverlapsClient,
    #[error(
        "others could change {0}. It must belong to root and must not be writable by its group or others. Run: chown root {0} && chmod go-w {0}"
    )]
    Unsafe(String),
    #[error("{0} is a link. Use the real file and folder, owned by root")]
    IsLink(String),
}

const KEYS: [&str; 5] = ["listen", "key_file", "client_key", "tun_name", "tun_address"];

/// Reads and checks a config text.
pub fn parse(text: &str) -> Result<Config, ConfigError> {
    let doc: DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| ConfigError::Toml(e.message().to_string()))?;
    for (key, _) in doc.iter() {
        if !KEYS.contains(&key) {
            return Err(ConfigError::UnknownKey(key.chars().take(64).collect()));
        }
    }
    let text_of = |key: &'static str| -> Result<Option<&str>, ConfigError> {
        match doc.get(key) {
            None => Ok(None),
            Some(item) => item.as_str().map(Some).ok_or(ConfigError::NotText(key)),
        }
    };

    let listen = match text_of("listen")? {
        None => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 443),
        Some(s) => s.parse().map_err(|_| ConfigError::BadListen)?,
    };
    // Port 0 would listen on a random port that the PC and the firewall do not know.
    if listen.port() == 0 {
        return Err(ConfigError::BadListen);
    }
    let key_file = match text_of("key_file")? {
        None => PathBuf::from("/etc/linkfuse/server.key"),
        Some(s) if is_absolute_unix_path(s) => PathBuf::from(s),
        Some(_) => return Err(ConfigError::BadKeyFile),
    };
    let client_key = match text_of("client_key")? {
        None => None,
        Some(s) => Some(PublicKey::from_base64(s).map_err(ConfigError::BadClientKey)?),
    };
    let tun_name = match text_of("tun_name")? {
        None => "lf0".to_string(),
        Some(s) if is_good_tun_name(s) => s.to_string(),
        Some(_) => return Err(ConfigError::BadTunName),
    };
    let (tun_address, tun_prefix) = match text_of("tun_address")? {
        None => (Ipv4Addr::new(10, 66, 0, 1), 30),
        Some(s) => parse_tun_address(s)?,
    };
    let tun_net = Ipv4Net::new(tun_address, tun_prefix).ok_or(ConfigError::BadTunAddress)?;
    if overlaps(tun_net, DEFAULT_CLIENT_INNER) {
        return Err(ConfigError::TunOverlapsClient);
    }
    Ok(Config {
        listen,
        key_file,
        client_key,
        tun_name,
        tun_address,
        tun_prefix,
    })
}

impl Config {
    /// The effective settings, one `name=value` per line, for `check-config`. The install
    /// script compares them with its own values. The PC's key is shown only as set or not set.
    pub fn summary(&self) -> String {
        format!(
            "listen={}\nkey_file={}\ntun_name={}\ntun_address={}/{}\nclient_key={}",
            self.listen,
            self.key_file.display(),
            self.tun_name,
            self.tun_address,
            self.tun_prefix,
            if self.client_key.is_some() { "set" } else { "not set" }
        )
    }
}

/// `config_text` with `client_key` set to `key`. Comments and the other settings are kept.
/// The result is checked again.
pub fn with_client_key(config_text: &str, key: &PublicKey) -> Result<String, ConfigError> {
    // Check the old text first, so a broken file is not made worse.
    parse(config_text)?;
    let mut doc: DocumentMut = config_text
        .parse()
        .map_err(|e: toml_edit::TomlError| ConfigError::Toml(e.message().to_string()))?;
    match doc.get_mut("client_key") {
        Some(Item::Value(value)) => {
            // Keep the comments around the old value.
            let decor = value.decor().clone();
            let mut new = Value::from(key.to_base64());
            *new.decor_mut() = decor;
            *value = new;
        }
        _ => {
            doc.insert("client_key", Item::Value(Value::from(key.to_base64())));
        }
    }
    let out = doc.to_string();
    parse(&out)?;
    Ok(out)
}

/// Reads the config file (at most `MAX_CONFIG_BYTES`) as text.
pub fn read_text(path: &Path) -> Result<String, ConfigError> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooBig);
    }
    String::from_utf8(bytes).map_err(|_| ConfigError::Toml("the file is not UTF-8".to_string()))
}

/// Reads and checks the config file.
pub fn read(path: &Path) -> Result<Config, ConfigError> {
    parse(&read_text(path)?)
}

/// True for a file or folder that only root can change: owned by root, and not writable by its
/// group or others. `mode` may include the file type bits.
pub fn is_safe_owner_and_mode(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

/// Refuses a config file, or the folder it is in, that anyone but root can change. The config
/// decides which PC may use the server, so whoever can write it can pair their own PC. A link
/// (for the file or the folder) is refused too: what it points to isn't checked.
#[cfg(unix)]
pub fn check_safe_location(path: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::MetadataExt;
    let folder = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut found = Vec::with_capacity(2);
    for p in [path, folder] {
        let meta = fs::symlink_metadata(p)?;
        if meta.file_type().is_symlink() {
            return Err(ConfigError::IsLink(p.display().to_string()));
        }
        found.push((p, meta));
    }
    for (p, meta) in found {
        if !is_safe_owner_and_mode(meta.uid(), meta.mode()) {
            return Err(ConfigError::Unsafe(p.display().to_string()));
        }
    }
    Ok(())
}

/// Writes a new config file. Fails if the file exists. On Unix its mode is 0640 (the service's
/// group may read it).
pub fn write_new(path: &Path, text: &str) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o640);
    }
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// Replaces the config file with `text` in one step: a new file next to it, then a rename.
/// On Unix the new file gets the old file's mode, owner and group.
pub fn replace(path: &Path, text: &str) -> io::Result<()> {
    let old = fs::symlink_metadata(path)?;
    if !old.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the config file is not a regular file",
        ));
    }
    let temp = sibling(path, ".new")?;
    // A leftover from an earlier failed run. `remove_file` removes a link, not its target.
    match fs::remove_file(&temp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(old.permissions().mode() & 0o777);
    }
    let result = (|| {
        let mut file = options.open(&temp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            std::os::unix::fs::fchown(&file, Some(old.uid()), Some(old.gid()))?;
            // The umask may have cleared bits of the mode.
            file.set_permissions(fs::Permissions::from_mode(old.mode() & 0o777))?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// `path` with `suffix` added to its file name.
pub(crate) fn sibling(path: &Path, suffix: &str) -> io::Result<PathBuf> {
    let mut name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path has no file name"))?
        .to_os_string();
    name.push(suffix);
    Ok(path.with_file_name(name))
}

/// An absolute path without "..", and without control characters (so `check-config` prints it
/// on one line).
fn is_absolute_unix_path(s: &str) -> bool {
    s.starts_with('/')
        && !s.chars().any(char::is_control)
        && s.split('/').all(|part| part != "..")
}

/// Linux allows up to 15 bytes. This allows a safe subset.
fn is_good_tun_name(s: &str) -> bool {
    (1..=15).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_tun_address(s: &str) -> Result<(Ipv4Addr, u8), ConfigError> {
    let (addr, prefix) = s.split_once('/').ok_or(ConfigError::BadTunAddress)?;
    let addr: Ipv4Addr = addr.parse().map_err(|_| ConfigError::BadTunAddress)?;
    // `u8::from_str` accepts a leading '+'; refuse it.
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) || prefix.len() > 2 {
        return Err(ConfigError::BadTunAddress);
    }
    let prefix: u8 = prefix.parse().map_err(|_| ConfigError::BadTunAddress)?;
    if !(1..=30).contains(&prefix) {
        return Err(ConfigError::BadTunAddress);
    }
    // Not the network or the broadcast address of its own network. The prefix is 1 to 30.
    let host_mask = u32::MAX >> prefix;
    let host_bits = u32::from(addr) & host_mask;
    if host_bits == 0 || host_bits == host_mask {
        return Err(ConfigError::BadTunAddress);
    }
    Ok((addr, prefix))
}

/// True when the two networks share any address.
fn overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    let shorter = a.prefix().min(b.prefix());
    Ipv4Net::new(a.addr(), shorter) == Ipv4Net::new(b.addr(), shorter)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

    fn full(client_key: &str) -> String {
        format!(
            "listen = \"0.0.0.0:443\"\nkey_file = \"/etc/linkfuse/server.key\"\n\
             client_key = \"{client_key}\"\ntun_name = \"lf0\"\ntun_address = \"10.66.0.1/30\"\n"
        )
    }

    #[test]
    fn config_parses_and_rejects_bad_keys() {
        let cfg = parse(&full(KEY)).expect("valid");
        assert_eq!(cfg.listen, "0.0.0.0:443".parse().expect("addr"));
        assert_eq!(cfg.key_file, PathBuf::from("/etc/linkfuse/server.key"));
        assert_eq!(cfg.client_key, Some(PublicKey([7; 32])));
        assert_eq!(cfg.tun_name, "lf0");
        assert_eq!(cfg.tun_address, Ipv4Addr::new(10, 66, 0, 1));
        assert_eq!(cfg.tun_prefix, 30);

        for bad in [
            "",
            "not base64!",
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw==",
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            " BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc= ",
            "_wcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
        ] {
            let result = parse(&full(bad));
            assert!(
                matches!(result, Err(ConfigError::BadClientKey(_))),
                "{bad:?}: {result:?}"
            );
        }
        // A key that is not text.
        assert!(matches!(
            parse("client_key = 42\n"),
            Err(ConfigError::NotText("client_key"))
        ));
    }

    #[test]
    fn the_default_text_parses_to_the_defaults() {
        let cfg = parse(DEFAULT_CONFIG_TEXT).expect("valid");
        assert_eq!(cfg, parse("").expect("empty is valid"));
        assert_eq!(cfg.listen, "0.0.0.0:443".parse().expect("addr"));
        assert_eq!(cfg.key_file, PathBuf::from("/etc/linkfuse/server.key"));
        assert_eq!(cfg.client_key, None);
        assert_eq!(cfg.tun_name, "lf0");
        assert_eq!((cfg.tun_address, cfg.tun_prefix), (Ipv4Addr::new(10, 66, 0, 1), 30));
    }

    #[test]
    fn bad_values_are_refused() {
        type Expected = fn(&ConfigError) -> bool;
        let cases: [(&str, Expected); 19] = [
            ("nope = 1", |e| matches!(e, ConfigError::UnknownKey(_))),
            ("[listen]\nx = 1", |e| matches!(e, ConfigError::NotText("listen"))),
            ("listen = \"[::]:443\"", |e| matches!(e, ConfigError::BadListen)),
            ("listen = \"0.0.0.0\"", |e| matches!(e, ConfigError::BadListen)),
            ("listen = \"0.0.0.0:70000\"", |e| matches!(e, ConfigError::BadListen)),
            ("listen = \"0.0.0.0:0\"", |e| matches!(e, ConfigError::BadListen)),
            ("key_file = \"server.key\"", |e| matches!(e, ConfigError::BadKeyFile)),
            ("key_file = \"/etc/../root/k\"", |e| matches!(e, ConfigError::BadKeyFile)),
            // TOML escapes: a newline or a tab inside the path.
            ("key_file = \"/etc/k\\nkey_file=/x\"", |e| matches!(e, ConfigError::BadKeyFile)),
            ("key_file = \"/etc/k\\t\"", |e| matches!(e, ConfigError::BadKeyFile)),
            ("tun_name = \"\"", |e| matches!(e, ConfigError::BadTunName)),
            ("tun_name = \"-lf0\"", |e| matches!(e, ConfigError::BadTunName)),
            ("tun_name = \"lf 0\"", |e| matches!(e, ConfigError::BadTunName)),
            ("tun_name = \"abcdefghijklmnop\"", |e| matches!(e, ConfigError::BadTunName)),
            ("tun_address = \"10.66.0.1\"", |e| matches!(e, ConfigError::BadTunAddress)),
            ("tun_address = \"10.66.0.1/31\"", |e| matches!(e, ConfigError::BadTunAddress)),
            ("tun_address = \"10.66.0.0/30\"", |e| matches!(e, ConfigError::BadTunAddress)),
            ("tun_address = \"10.66.0.1/+30\"", |e| matches!(e, ConfigError::BadTunAddress)),
            ("tun_address = \"198.18.0.1/24\"", |e| matches!(e, ConfigError::TunOverlapsClient)),
        ];
        for (text, is_expected) in cases {
            match parse(text) {
                Err(e) => assert!(is_expected(&e), "{text:?}: {e:?}"),
                Ok(cfg) => panic!("{text:?} was accepted: {cfg:?}"),
            }
        }
        assert!(matches!(parse("listen = "), Err(ConfigError::Toml(_))));
        // A 15-character name and other good values pass.
        assert!(parse("tun_name = \"abcdefghijklmno\"").is_ok());
        assert!(parse("tun_address = \"192.168.77.1/24\"").is_ok());
        assert!(parse("listen = \"127.0.0.1:51820\"").is_ok());
    }

    #[test]
    fn only_root_owned_files_that_others_cannot_change_are_safe() {
        // root:linkfuse 0640 (the config) and root:root 0755 (a folder) are fine.
        assert!(is_safe_owner_and_mode(0, 0o640));
        assert!(is_safe_owner_and_mode(0, 0o750));
        assert!(is_safe_owner_and_mode(0, 0o755));
        assert!(is_safe_owner_and_mode(0, 0o600));
        // Another owner, or writable by the group or others, is refused.
        assert!(!is_safe_owner_and_mode(1000, 0o640));
        assert!(!is_safe_owner_and_mode(1000, 0o400));
        assert!(!is_safe_owner_and_mode(0, 0o660));
        assert!(!is_safe_owner_and_mode(0, 0o642));
        assert!(!is_safe_owner_and_mode(0, 0o1777));
        // The file type bits are ignored.
        assert!(is_safe_owner_and_mode(0, 0o100_640));
        assert!(is_safe_owner_and_mode(0, 0o040_750));
    }

    #[test]
    fn effective_settings_are_printed_one_per_line() {
        let cfg = parse(DEFAULT_CONFIG_TEXT).expect("valid");
        assert_eq!(
            cfg.summary(),
            "listen=0.0.0.0:443\nkey_file=/etc/linkfuse/server.key\ntun_name=lf0\n\
             tun_address=10.66.0.1/30\nclient_key=not set"
        );
        let paired = parse(&full(KEY)).expect("valid");
        // The PC's public key is not printed, only whether it is set.
        assert!(paired.summary().ends_with("client_key=set"), "{}", paired.summary());
        assert!(!paired.summary().contains(KEY));
    }

    #[test]
    fn errors_do_not_echo_the_client_key() {
        let almost = &KEY[..43];
        let e = parse(&full(almost)).expect_err("bad");
        assert!(!e.to_string().contains(almost), "{e}");
    }

    #[test]
    fn the_link_refusal_says_what_to_do_and_is_not_the_owner_message() {
        // Runs on every platform: the text, apart from the Unix-only check that raises it.
        let text = ConfigError::IsLink("/etc/linkfuse/server.toml".into()).to_string();
        assert!(text.contains("/etc/linkfuse/server.toml") && text.contains("is a link"), "{text}");
        assert!(text.contains("real file") && text.contains("root"), "{text}");
        let unsafe_text = ConfigError::Unsafe("/etc/linkfuse".into()).to_string();
        assert_ne!(text, unsafe_text);
        assert!(!text.contains("chmod"), "{text}");
    }

    #[test]
    fn set_client_adds_or_replaces_the_key_and_keeps_comments() {
        let key = PublicKey([9; 32]);
        let added = with_client_key(DEFAULT_CONFIG_TEXT, &key).expect("added");
        assert_eq!(parse(&added).expect("valid").client_key, Some(key));
        assert!(added.contains("# LinkFuse server settings."));
        assert!(added.contains("tun_address = \"10.66.0.1/30\""));

        let other = PublicKey([3; 32]);
        let text = "# top\nlisten = \"0.0.0.0:443\"\n# the PC\nclient_key = \"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\" # old\n";
        let replaced = with_client_key(text, &other).expect("replaced");
        let cfg = parse(&replaced).expect("valid");
        assert_eq!(cfg.client_key, Some(other));
        assert!(!replaced.contains(KEY), "{replaced}");
        assert!(replaced.contains("# the PC"), "{replaced}");
        assert!(replaced.contains("# top"), "{replaced}");
        assert_eq!(replaced.matches("client_key").count(), 1, "{replaced}");

        // A broken file is not changed.
        assert!(with_client_key("nope = 1\n", &key).is_err());
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "linkfuse-server-config-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn files_are_written_new_replaced_and_read_with_a_bound() {
        let dir = temp_dir("files");
        let path = dir.join("server.toml");
        write_new(&path, DEFAULT_CONFIG_TEXT).expect("written");
        assert_eq!(
            write_new(&path, "x").expect_err("exists").kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(read_text(&path).expect("read"), DEFAULT_CONFIG_TEXT);

        let new = with_client_key(DEFAULT_CONFIG_TEXT, &PublicKey([9; 32])).expect("edit");
        replace(&path, &new).expect("replaced");
        assert_eq!(read(&path).expect("read").client_key, Some(PublicKey([9; 32])));
        assert!(!sibling(&path, ".new").expect("name").exists());

        let big = dir.join("big.toml");
        fs::write(&big, vec![b'#'; MAX_CONFIG_BYTES as usize + 1]).expect("write");
        assert!(matches!(read_text(&big), Err(ConfigError::TooBig)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_config_others_can_change_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("safe");
        let path = dir.join("server.toml");
        write_new(&path, DEFAULT_CONFIG_TEXT).expect("written");
        let result = check_safe_location(&path);
        // As root the temp file belongs to root: then only a writable mode is refused.
        let uid = fs::metadata(&path).map(|m| std::os::unix::fs::MetadataExt::uid(&m));
        if uid.ok() == Some(0) {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).expect("chmod");
            assert!(matches!(check_safe_location(&path), Err(ConfigError::Unsafe(_))));
        } else {
            assert!(matches!(result, Err(ConfigError::Unsafe(_))), "{result:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_config_or_folder_that_is_a_link_is_refused() {
        // The check looks at the link itself, never at what it points to.
        let dir = temp_dir("link");
        let real = dir.join("real.toml");
        write_new(&real, DEFAULT_CONFIG_TEXT).expect("written");
        let link = dir.join("server.toml");
        std::os::unix::fs::symlink(&real, &link).expect("file link");
        let result = check_safe_location(&link);
        assert!(matches!(result, Err(ConfigError::IsLink(_))), "{result:?}");

        let linked_dir = dir.join("linked");
        std::os::unix::fs::symlink(&dir, &linked_dir).expect("folder link");
        let result = check_safe_location(&linked_dir.join("real.toml"));
        assert!(matches!(&result, Err(ConfigError::IsLink(p)) if p.ends_with("linked")), "{result:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn new_and_replaced_files_keep_mode_0640() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("mode");
        let path = dir.join("server.toml");
        write_new(&path, DEFAULT_CONFIG_TEXT).expect("written");
        let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&path) & !0o640, 0);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("chmod");
        replace(&path, DEFAULT_CONFIG_TEXT).expect("replaced");
        assert_eq!(mode(&path), 0o640);
        let _ = fs::remove_dir_all(&dir);
    }
}
