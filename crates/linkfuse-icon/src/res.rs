//! Windows resource files (`.res`), so the build scripts can give the .exe files their icon and
//! version information without needing the Windows SDK's resource compiler.
//!
//! A `.res` file is a list of entries: a header (data size, header size, type, name, data
//! version, memory flags, language, version, characteristics) followed by the data, each padded
//! to 4 bytes; it starts with an empty entry. An icon is one `RT_ICON` entry per image plus an
//! `RT_GROUP_ICON` entry that lists them. Explorer, the taskbar and shortcuts show an .exe's
//! first icon group. The linker (`link.exe`) takes the file as one of its inputs.
//!
//! Version information (`RT_VERSION`) is a tree of blocks, each a length, a value length, a type,
//! a UTF-16 key and a value, then its children, everything on 4-byte boundaries: the fixed
//! version numbers at the root, then the strings Explorer's Details tab and Task Manager show.
//! Both are laid out byte for byte like the resource compiler's (`rc.exe`) output; the tests
//! compare against a file it made.

use crate::ico;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;
/// Memory flags the resource compiler writes: MOVEABLE | DISCARDABLE for images, plus PURE for
/// the group; MOVEABLE | PURE for version information.
const FLAGS_IMAGE: u16 = 0x1010;
const FLAGS_GROUP: u16 = 0x1030;
const FLAGS_VERSION: u16 = 0x0030;
/// English (United States), the resource compiler's usual language.
const LANGUAGE: u16 = 0x0409;

/// What Windows shows about a program (Explorer's Details tab, the name Task Manager gives it),
/// and what code signing services check.
#[derive(Debug, Clone, Copy)]
pub struct VersionInfo<'a> {
    /// The version, such as Cargo's `0.1.0`. A `-beta.1` or `+build` suffix is shown but left
    /// out of the version numbers.
    pub version: &'a str,
    pub product_name: &'a str,
    /// The name Task Manager shows for the running program.
    pub file_description: &'a str,
    pub internal_name: &'a str,
    pub original_filename: &'a str,
    pub copyright: &'a str,
}

/// A `.res` file for a program: its icon (`ico_file`, as icon group 1) and its version
/// information.
pub fn program(ico_file: &[u8], info: &VersionInfo) -> Result<Vec<u8>, String> {
    let mut out = icon(ico_file, 1)?;
    push_entry(&mut out, RT_VERSION, 1, FLAGS_VERSION, LANGUAGE, &version(info)?);
    Ok(out)
}

/// A `.res` file with the icon in `ico_file` as icon group `group`; its images get the ids 1, 2, …
pub fn icon(ico_file: &[u8], group: u16) -> Result<Vec<u8>, String> {
    let images = ico::entries(ico_file)?;
    if images.is_empty() {
        return Err("the icon has no images".into());
    }
    let count = u16::try_from(images.len()).map_err(|_| "too many images".to_string())?;
    let mut out = Vec::new();
    push_entry(&mut out, 0, 0, 0, 0, &[]);
    // The group: a GRPICONDIR (reserved, type 1 = icon, count) and a 14-byte entry per image.
    let mut dir = Vec::with_capacity(6 + 14 * images.len());
    dir.extend_from_slice(&0u16.to_le_bytes());
    dir.extend_from_slice(&1u16.to_le_bytes());
    dir.extend_from_slice(&count.to_le_bytes());
    for (id, image) in (1..=count).zip(&images) {
        push_entry(&mut out, RT_ICON, id, FLAGS_IMAGE, LANGUAGE, image.data);
        dir.extend_from_slice(&[image.width, image.height, image.colours, 0]);
        dir.extend_from_slice(&image.planes.to_le_bytes());
        dir.extend_from_slice(&image.bit_count.to_le_bytes());
        let len = u32::try_from(image.data.len()).map_err(|_| "an image is too large".to_string())?;
        dir.extend_from_slice(&len.to_le_bytes());
        dir.extend_from_slice(&id.to_le_bytes());
    }
    push_entry(&mut out, RT_GROUP_ICON, group, FLAGS_GROUP, LANGUAGE, &dir);
    Ok(out)
}

/// Append one entry; its type and name are numbers (ordinals).
fn push_entry(out: &mut Vec<u8>, kind: u16, name: u16, flags: u16, language: u16, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // data size
    out.extend_from_slice(&32u32.to_le_bytes()); // header size
    out.extend_from_slice(&[0xFF, 0xFF]); // type is an ordinal…
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&[0xFF, 0xFF]); // …and so is the name
    out.extend_from_slice(&name.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // data version
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&language.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // version
    out.extend_from_slice(&0u32.to_le_bytes()); // characteristics
    out.extend_from_slice(data);
    pad(out);
}

/// Pad with zeros to a multiple of 4 bytes.
fn pad(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// The `VS_VERSIONINFO` tree: the version numbers, the strings (US English, Unicode), and the
/// translation list Windows uses to find them.
fn version(info: &VersionInfo) -> Result<Vec<u8>, String> {
    let [major, minor, patch, build] = version_numbers(info.version)?;
    let high = (u32::from(major) << 16) | u32::from(minor);
    let low = (u32::from(patch) << 16) | u32::from(build);
    // VS_FIXEDFILEINFO: signature, structure version, file and product version, flags mask,
    // flags, operating system (Windows NT, 32-bit API), type (application), subtype, date.
    let mut fixed = Vec::with_capacity(52);
    for v in [0xFEEF_04BD, 0x0001_0000, high, low, high, low, 0x3F, 0, 0x0004_0004, 1, 0, 0, 0] {
        fixed.extend_from_slice(&u32::to_le_bytes(v));
    }
    let strings = [
        ("FileDescription", info.file_description),
        ("FileVersion", info.version),
        ("InternalName", info.internal_name),
        ("LegalCopyright", info.copyright),
        ("OriginalFilename", info.original_filename),
        ("ProductName", info.product_name),
        ("ProductVersion", info.version),
    ]
    .iter()
    .map(|(key, text)| block(key, Value::Text(text), &[]))
    .collect::<Result<Vec<_>, _>>()?;
    let table = block("040904B0", Value::Empty, &strings)?;
    let string_info = block("StringFileInfo", Value::Empty, &[table])?;
    // US English (0x0409), Unicode (code page 1200 = 0x04B0).
    let translation = block("Translation", Value::Binary(&[0x09, 0x04, 0xB0, 0x04]), &[])?;
    let var_info = block("VarFileInfo", Value::Empty, &[translation])?;
    block("VS_VERSION_INFO", Value::Binary(&fixed), &[string_info, var_info])
}

/// What a version block holds besides its children.
enum Value<'a> {
    Empty,
    Binary(&'a [u8]),
    Text(&'a str),
}

/// One version block: its length, its value's length (bytes, or characters for text), its type
/// (0 binary, 1 text) and its key, then its value and its children, each starting on a 4-byte
/// boundary.
fn block(key: &str, value: Value, children: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let mut out = vec![0; 6];
    push_wide(&mut out, key);
    pad(&mut out);
    let (value_length, kind): (usize, u16) = match value {
        Value::Empty => (0, 1),
        Value::Binary(bytes) => {
            out.extend_from_slice(bytes);
            (bytes.len(), 0)
        }
        Value::Text(text) => (push_wide(&mut out, text), 1),
    };
    for child in children {
        pad(&mut out);
        out.extend_from_slice(child);
    }
    let too_long = || format!("the version block {key:?} is too long");
    let length = u16::try_from(out.len()).map_err(|_| too_long())?;
    let value_length = u16::try_from(value_length).map_err(|_| too_long())?;
    out[0..2].copy_from_slice(&length.to_le_bytes());
    out[2..4].copy_from_slice(&value_length.to_le_bytes());
    out[4..6].copy_from_slice(&kind.to_le_bytes());
    Ok(out)
}

/// Append `text` as UTF-16 with a closing NUL; returns how many UTF-16 units that took.
fn push_wide(out: &mut Vec<u8>, text: &str) -> usize {
    let start = out.len();
    for unit in text.encode_utf16().chain([0]) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    (out.len() - start) / 2
}

/// `1.2.3` → `[1, 2, 3, 0]`; a `-beta.1` or `+build` suffix is left out.
fn version_numbers(version: &str) -> Result<[u16; 4], String> {
    let bad = || format!("{version:?} is not a version like 1.2.3");
    let numbers = version.split(['-', '+']).next().unwrap_or(version);
    let parts: Vec<&str> = numbers.split('.').collect();
    if parts.len() > 4 {
        return Err(bad());
    }
    let mut out = [0; 4];
    for (slot, part) in out.iter_mut().zip(&parts) {
        *slot = part.parse().map_err(|_| bad())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ico::{Image, file};

    fn u16_at(b: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([b[at], b[at + 1]])
    }
    fn u32_at(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
    }

    #[test]
    fn icon_resources_are_laid_out_like_the_resource_compilers() {
        let ico = file(&[Image { size: 16, data: vec![7; 5] }, Image { size: 256, data: vec![9; 8] }]);
        let res = icon(&ico, 1).expect("res");
        // The empty first entry.
        assert_eq!(&res[..8], &[0, 0, 0, 0, 32, 0, 0, 0]);
        assert_eq!(&res[8..16], &[0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0]);
        // First image: RT_ICON id 1, 5 bytes of data padded to 8.
        let e1 = 32;
        assert_eq!((u32_at(&res, e1), u16_at(&res, e1 + 10), u16_at(&res, e1 + 14)), (5, RT_ICON, 1));
        assert_eq!((u16_at(&res, e1 + 20), u16_at(&res, e1 + 22)), (FLAGS_IMAGE, LANGUAGE));
        assert_eq!(&res[e1 + 32..e1 + 37], &[7; 5]);
        // Second image starts after the padding.
        let e2 = e1 + 32 + 8;
        assert_eq!((u32_at(&res, e2), u16_at(&res, e2 + 10), u16_at(&res, e2 + 14)), (8, RT_ICON, 2));
        // The group lists both, with their sizes and ids.
        let g = e2 + 32 + 8;
        assert_eq!((u32_at(&res, g), u16_at(&res, g + 10), u16_at(&res, g + 14)), (6 + 2 * 14, RT_GROUP_ICON, 1));
        let dir = &res[g + 32..];
        assert_eq!((u16_at(dir, 2), u16_at(dir, 4)), (1, 2));
        assert_eq!(&dir[6..10], &[16, 16, 0, 0]);
        assert_eq!((u16_at(dir, 10), u16_at(dir, 12), u32_at(dir, 14), u16_at(dir, 18)), (1, 32, 5, 1));
        assert_eq!(&dir[20..24], &[0, 0, 0, 0], "256 px");
        assert_eq!((u32_at(dir, 28), u16_at(dir, 32)), (8, 2));
        assert_eq!(res.len() % 4, 0);
    }

    /// `testdata/version.res` is the Windows SDK resource compiler's output for
    /// `testdata/version.rc` (`rc /nologo /fo version.res version.rc`).
    #[test]
    fn version_information_matches_the_resource_compilers() {
        let info = VersionInfo {
            version: "1.2.3-beta.4",
            product_name: "LinkFuse",
            file_description: "LinkFuse test",
            internal_name: "test",
            original_filename: "test.exe",
            copyright: "Copyright © 2026 the LinkFuse authors",
        };
        let mut res = Vec::new();
        push_entry(&mut res, 0, 0, 0, 0, &[]);
        push_entry(&mut res, RT_VERSION, 1, FLAGS_VERSION, LANGUAGE, &version(&info).expect("version"));
        assert_eq!(res, include_bytes!("../testdata/version.res"));
    }

    #[test]
    fn a_program_has_its_icon_then_its_version() {
        let ico = file(&[Image { size: 16, data: vec![7; 5] }]);
        let info = VersionInfo {
            version: "0.1.0",
            product_name: "LinkFuse",
            file_description: "LinkFuse",
            internal_name: "linkfuse",
            original_filename: "linkfuse.exe",
            copyright: "c",
        };
        let res = program(&ico, &info).expect("res");
        let icon_only = icon(&ico, 1).expect("icon");
        assert_eq!(&res[..icon_only.len()], &icon_only[..]);
        let v = icon_only.len();
        assert_eq!((u16_at(&res, v + 10), u16_at(&res, v + 14), u16_at(&res, v + 20)), (RT_VERSION, 1, FLAGS_VERSION));
        assert_eq!(res.len() % 4, 0);
    }

    #[test]
    fn version_numbers_come_from_the_version() {
        assert_eq!(version_numbers("0.1.0"), Ok([0, 1, 0, 0]));
        assert_eq!(version_numbers("1.2.3-beta.4"), Ok([1, 2, 3, 0]));
        assert_eq!(version_numbers("1.2.3+build.5"), Ok([1, 2, 3, 0]));
        assert_eq!(version_numbers("1.2.3.4"), Ok([1, 2, 3, 4]));
        for bad in ["", "x", "1.x.0", "1.2.3.4.5", "70000.0.0"] {
            assert!(version_numbers(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_broken_icon_is_an_error() {
        assert!(icon(b"not an icon", 1).is_err());
        assert!(icon(&file(&[]), 1).is_err(), "no images");
    }
}
