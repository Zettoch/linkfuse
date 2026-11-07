//! Windows resource files (`.res`), so the build scripts can give the .exe files their icon
//! without needing the Windows SDK's resource compiler.
//!
//! A `.res` file is a list of entries: a header (data size, header size, type, name, data
//! version, memory flags, language, version, characteristics) followed by the data, each padded
//! to 4 bytes; it starts with an empty entry. An icon is one `RT_ICON` entry per image plus an
//! `RT_GROUP_ICON` entry that lists them. Explorer, the taskbar and shortcuts show an .exe's
//! first icon group. The linker (`link.exe`) takes the file as one of its inputs.

use crate::ico;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
/// Memory flags the resource compiler writes: MOVEABLE | DISCARDABLE for images, plus PURE for
/// the group.
const FLAGS_IMAGE: u16 = 0x1010;
const FLAGS_GROUP: u16 = 0x1030;
/// English (United States), the resource compiler's usual language.
const LANGUAGE: u16 = 0x0409;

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
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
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

    #[test]
    fn a_broken_icon_is_an_error() {
        assert!(icon(b"not an icon", 1).is_err());
        assert!(icon(&file(&[]), 1).is_err(), "no images");
    }
}
