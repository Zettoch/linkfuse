//! Which adapter settings whole-system mode turned off (see `linkfuse_tun::strong_host`), kept in
//! the registry for the next start after a crash.
//!
//! They are in `HKEY_LOCAL_MACHINE\SOFTWARE\LinkFuse\HostSettings`, where only administrators can
//! write: otherwise another program could make LinkFuse turn a setting on. The key is volatile.
//! Windows drops it at a restart, and the changes themselves last no longer either. One value per
//! adapter and IP version: its name is the adapter's id and `v4` or `v6`, its number says which
//! settings were on.

use linkfuse_core::iface::parse_adapter_guid;
use linkfuse_tun::strong_host::Note;
#[cfg(windows)]
use {crate::pairing_record::reg, linkfuse_tun::strong_host::HostNotes, std::io};

const WEAK_SEND: u32 = 1;
const FORWARDING: u32 = 2;

/// The value that keeps `note`: its name and number.
fn to_value(note: &Note) -> (String, u32) {
    let name = format!("{} {}", note.adapter_id, if note.v6 { "v6" } else { "v4" });
    (name, if note.weak_send { WEAK_SEND } else { 0 } | if note.forwarding { FORWARDING } else { 0 })
}

/// The note in a value; `None` when LinkFuse didn't write it.
fn from_value(name: &str, number: u32) -> Option<Note> {
    let (id, version) = name.split_once(' ')?;
    let v6 = match version {
        "v4" => false,
        "v6" => true,
        _ => return None,
    };
    if number == 0 || number & !(WEAK_SEND | FORWARDING) != 0 {
        return None;
    }
    let adapter_id = parse_adapter_guid(id)?;
    Some(Note { adapter_id, v6, weak_send: number & WEAK_SEND != 0, forwarding: number & FORWARDING != 0 })
}

/// The most values read.
#[cfg(windows)]
const MAX_NOTES: usize = 256;
#[cfg(windows)]
const PARENT: &str = r"SOFTWARE\LinkFuse";
#[cfg(windows)]
const KEY: &str = "HostSettings";

/// The notes in the registry (see the module notes). Tests never use it.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct RegistryNotes;

#[cfg(windows)]
impl HostNotes for RegistryNotes {
    fn load(&self) -> io::Result<Vec<Note>> {
        let key = match reg(windows_registry::LOCAL_MACHINE.open(format!(r"{PARENT}\{KEY}"))) {
            Ok(key) => key,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let values = reg(key.values())?.take(MAX_NOTES);
        Ok(values.filter_map(|(name, value)| from_value(&name, u32::try_from(value).ok()?)).collect())
    }

    fn save(&self, note: &Note) -> io::Result<()> {
        // The parent first, as a normal key: made together, it would be volatile too, and the
        // pairing records could not be kept in it.
        let parent = reg(windows_registry::LOCAL_MACHINE.create(PARENT))?;
        let key = reg(parent.options().read().write().create().volatile().open(KEY))?;
        let (name, number) = to_value(note);
        reg(key.set_u32(name, number))
    }

    fn remove(&self, note: &Note) -> io::Result<()> {
        let path = format!(r"{PARENT}\{KEY}");
        let removed = reg(windows_registry::LOCAL_MACHINE.options().read().write().open(path))
            .and_then(|key| reg(key.remove_value(to_value(note).0)));
        match removed {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "AAAAAAAA-0000-4000-8000-000000000001";

    #[test]
    fn a_note_survives_the_registry() {
        for v6 in [false, true] {
            for (weak_send, forwarding) in [(true, false), (false, true), (true, true)] {
                let note = Note { adapter_id: ID.into(), v6, weak_send, forwarding };
                let (name, number) = to_value(&note);
                assert_eq!(from_value(&name, number), Some(note));
            }
        }
    }

    #[test]
    fn values_linkfuse_did_not_write_are_ignored() {
        let v4 = format!("{ID} v4");
        for (name, number) in [("", 1), ("v4", 1), ("x v4", 1), (ID, 1), (&*v4, 0), (&*v4, 4), (&*format!("{ID} v5"), 1)] {
            assert_eq!(from_value(name, number), None, "{name} = {number}");
        }
    }
}
