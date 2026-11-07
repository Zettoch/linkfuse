//! `.ico` files: Windows' icon format, one file holding the same icon at several sizes.
//!
//! Layout: a 6-byte header, a 16-byte directory entry per image, then the images. Images smaller
//! than 256 px are stored as 32-bit BMP data (see [`bmp`]), 256 px ones as PNG, as Windows' own
//! tools do.

/// One image for [`file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// Width and height in pixels (1 to 256).
    pub size: u32,
    /// The image as stored: PNG, or the data from [`bmp`].
    pub data: Vec<u8>,
}

/// One directory entry of an `.ico` file, as read by [`entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// Width and height bytes (0 means 256).
    pub width: u8,
    pub height: u8,
    pub colours: u8,
    pub planes: u16,
    pub bit_count: u16,
    /// The image's bytes inside the file.
    pub data: &'a [u8],
}

/// An image as icons store it in BMP form: a BITMAPINFOHEADER (whose height counts the colour
/// image and its mask), the BGRA pixels bottom row first, then a 1-bit mask (1 = transparent),
/// each mask row padded to 4 bytes. `rgba` is `size` × `size` pixels, top row first.
pub fn bmp(size: u32, rgba: &[u8]) -> Vec<u8> {
    let n = size as usize;
    assert_eq!(rgba.len(), n * n * 4, "rgba must hold size × size pixels");
    let mask_row = n.div_ceil(32) * 4;
    let image_bytes = n * n * 4 + mask_row * n;
    let mut out = Vec::with_capacity(40 + image_bytes);
    out.extend_from_slice(&40u32.to_le_bytes()); // header size
    out.extend_from_slice(&size.to_le_bytes()); // width
    out.extend_from_slice(&(2 * size).to_le_bytes()); // height: image + mask
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB (uncompressed)
    out.extend_from_slice(&(image_bytes as u32).to_le_bytes());
    out.extend_from_slice(&[0; 16]); // resolution and palette: unused
    for row in (0..n).rev() {
        for p in rgba[row * n * 4..(row + 1) * n * 4].as_chunks::<4>().0 {
            out.extend_from_slice(&[p[2], p[1], p[0], p[3]]);
        }
    }
    for row in (0..n).rev() {
        let mut bits = vec![0u8; mask_row];
        for (col, p) in rgba[row * n * 4..(row + 1) * n * 4].as_chunks::<4>().0.iter().enumerate() {
            if p[3] == 0 {
                bits[col / 8] |= 0x80 >> (col % 8);
            }
        }
        out.extend_from_slice(&bits);
    }
    out
}

/// An `.ico` file holding `images`, in that order.
pub fn file(images: &[Image]) -> Vec<u8> {
    let count = u16::try_from(images.len()).expect("too many images for one icon");
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type: icon
    out.extend_from_slice(&count.to_le_bytes());
    let mut offset = 6 + 16 * images.len();
    for img in images {
        assert!((1..=256).contains(&img.size), "icon images are 1 to 256 px");
        let side = (img.size % 256) as u8; // 256 is written as 0
        out.extend_from_slice(&[side, side, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        out.extend_from_slice(&(img.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += img.data.len();
    }
    for img in images {
        out.extend_from_slice(&img.data);
    }
    out
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The directory of an `.ico` file, with each image's bytes. Fails if the file isn't an icon or
/// is cut short.
pub fn entries(ico: &[u8]) -> Result<Vec<Entry<'_>>, String> {
    let bad = |why: &str| format!("not a usable .ico file: {why}");
    if u16_at(ico, 0) != Some(0) || u16_at(ico, 2) != Some(1) {
        return Err(bad("wrong header"));
    }
    let count = usize::from(u16_at(ico, 4).ok_or_else(|| bad("too short"))?);
    (0..count)
        .map(|i| {
            let at = 6 + 16 * i;
            let e = ico.get(at..at + 16).ok_or_else(|| bad("directory cut short"))?;
            let len = u32_at(e, 8).ok_or_else(|| bad("directory cut short"))? as usize;
            let start = u32_at(e, 12).ok_or_else(|| bad("directory cut short"))? as usize;
            let data = start
                .checked_add(len)
                .and_then(|end| ico.get(start..end))
                .ok_or_else(|| bad("an image lies outside the file"))?;
            Ok(Entry {
                width: e[0],
                height: e[1],
                colours: e[2],
                planes: u16_at(e, 4).ok_or_else(|| bad("directory cut short"))?,
                bit_count: u16_at(e, 6).ok_or_else(|| bad("directory cut short"))?,
                data,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bmp_layout() {
        // 2 × 2: top-left opaque red, the rest transparent.
        let mut rgba = vec![0u8; 16];
        rgba[..4].copy_from_slice(&[255, 0, 0, 255]);
        let b = bmp(2, &rgba);
        assert_eq!(b.len(), 40 + 16 + 2 * 4);
        assert_eq!(u32_at(&b, 4), Some(2));
        assert_eq!(u32_at(&b, 8), Some(4), "height counts image and mask");
        // Bottom row first: the red pixel is the first pixel of the second stored row, as BGRA.
        assert_eq!(&b[40 + 8..40 + 12], &[0, 0, 255, 255]);
        // Mask: bottom row both transparent (11......), top row only the second (01......).
        assert_eq!(&b[56..60], &[0b1100_0000, 0, 0, 0]);
        assert_eq!(&b[60..64], &[0b0100_0000, 0, 0, 0]);
    }

    #[test]
    fn file_round_trip() {
        let images = [
            Image { size: 16, data: vec![1; 10] },
            Image { size: 256, data: vec![2; 5] },
        ];
        let f = file(&images);
        let e = entries(&f).expect("entries");
        assert_eq!(e.len(), 2);
        assert_eq!((e[0].width, e[0].height, e[0].planes, e[0].bit_count), (16, 16, 1, 32));
        assert_eq!(e[0].data, &[1; 10]);
        assert_eq!((e[1].width, e[1].height), (0, 0), "256 is stored as 0");
        assert_eq!(e[1].data, &[2; 5]);
    }

    #[test]
    fn broken_files_are_refused() {
        assert!(entries(b"").is_err());
        assert!(entries(b"\0\0\x02\0\x01\0").is_err(), "a cursor, not an icon");
        let mut f = file(&[Image { size: 16, data: vec![1; 10] }]);
        f.truncate(f.len() - 1);
        assert!(entries(&f).is_err(), "image cut short");
    }
}
