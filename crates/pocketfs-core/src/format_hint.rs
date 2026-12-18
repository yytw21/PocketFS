//! Format-aware access hints.
//!
//! A generic read-ahead cache only knows "the next chunk is probably next". Two very
//! common access patterns on a phone drive are not sequential at all:
//!
//! * Opening an MP4/MOV: players read the file head, then jump to the `moov` box (the
//!   sample index), which phone cameras usually write at the *end* of the file, and
//!   only then can they seek. [`mp4_index_range`] finds that box from a few headers so
//!   it can be fetched in parallel right after the first read.
//! * Browsing a photo folder: Explorer opens every image just to read its header and
//!   embedded thumbnail. [`is_thumbnail_source`] marks files for which prefetching the
//!   head of the *next* files in the folder pays off.

/// Upper bound on top-level boxes walked; real files have fewer than ten.
const MAX_BOXES: usize = 64;

pub fn extension_lower(name: &str) -> String {
    match name.rfind('.') {
        Some(i) if i + 1 < name.len() => name[i + 1..].to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// ISO base media files (MP4/MOV/3GP and friends) whose index lives in a `moov` box.
pub fn is_isobmff_video(name: &str) -> bool {
    matches!(
        extension_lower(name).as_str(),
        "mp4" | "m4v" | "mov" | "3gp" | "3g2" | "m4a"
    )
}

/// Files Explorer opens just to read a header or an embedded thumbnail.
pub fn is_thumbnail_source(name: &str) -> bool {
    matches!(
        extension_lower(name).as_str(),
        "jpg" | "jpeg" | "heic" | "heif" | "png" | "webp" | "dng" | "gif" | "bmp"
    )
}

/// A top-level ISO-BMFF box: `[offset, offset + size)` with the given four-cc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoxSpan {
    pub kind: [u8; 4],
    pub offset: u64,
    pub size: u64,
}

/// Parses one box header from `hdr` (bytes starting at `offset`). Returns `None` if the
/// header is truncated or malformed.
pub fn parse_box_header(hdr: &[u8], offset: u64, file_len: u64) -> Option<BoxSpan> {
    if hdr.len() < 8 {
        return None;
    }
    let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
    let kind = [hdr[4], hdr[5], hdr[6], hdr[7]];
    if !kind.iter().all(|c| c.is_ascii_graphic() || *c == b' ') {
        return None;
    }
    let size = match size32 {
        0 => file_len.checked_sub(offset)?, // box runs to end of file
        1 => {
            if hdr.len() < 16 {
                return None;
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&hdr[8..16]);
            u64::from_be_bytes(b)
        }
        s => s,
    };
    let header_len = if size32 == 1 { 16 } else { 8 };
    if size < header_len || offset.checked_add(size)? > file_len {
        return None;
    }
    Some(BoxSpan { kind, offset, size })
}

/// Walks the top-level boxes and returns the span of `moov`, or `None` if the file is not
/// an ISO-BMFF file or has no `moov`. `read(offset, len)` returns up to `len` bytes at
/// `offset`. Each step reads only a 16-byte header, so finding a tail `moov` behind a
/// multi-GB `mdat` costs two or three small reads.
pub fn mp4_index_range(
    file_len: u64,
    mut read: impl FnMut(u64, usize) -> Option<Vec<u8>>,
) -> Option<BoxSpan> {
    let mut off = 0u64;
    for i in 0..MAX_BOXES {
        if off + 8 > file_len {
            return None;
        }
        let hdr = read(off, 16)?;
        let b = parse_box_header(&hdr, off, file_len)?;
        // The first box of a real MP4/MOV is ftyp (or a legacy wide/free/mdat in old MOVs).
        if i == 0 && !matches!(&b.kind, b"ftyp" | b"wide" | b"free" | b"mdat" | b"moov" | b"skip") {
            return None;
        }
        if &b.kind == b"moov" {
            return Some(b);
        }
        off = b.offset + b.size;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boxed(kind: &[u8; 4], payload_len: usize) -> Vec<u8> {
        let mut v = ((payload_len + 8) as u32).to_be_bytes().to_vec();
        v.extend_from_slice(kind);
        v.extend(std::iter::repeat(0u8).take(payload_len));
        v
    }

    fn reader(data: &[u8]) -> impl FnMut(u64, usize) -> Option<Vec<u8>> + '_ {
        move |off, len| {
            let s = off as usize;
            if s >= data.len() {
                return None;
            }
            Some(data[s..(s + len).min(data.len())].to_vec())
        }
    }

    #[test]
    fn finds_tail_moov_behind_mdat() {
        let mut f = boxed(b"ftyp", 24);
        f.extend(boxed(b"mdat", 100_000));
        let moov_off = f.len() as u64;
        f.extend(boxed(b"moov", 5000));
        let mut reads = 0;
        let mut r = reader(&f);
        let span = mp4_index_range(f.len() as u64, |o, l| {
            reads += 1;
            r(o, l)
        })
        .unwrap();
        assert_eq!(span.offset, moov_off);
        assert_eq!(span.size, 5008);
        assert_eq!(reads, 3, "only box headers should be read");
    }

    #[test]
    fn finds_faststart_moov() {
        let mut f = boxed(b"ftyp", 16);
        let moov_off = f.len() as u64;
        f.extend(boxed(b"moov", 300));
        f.extend(boxed(b"mdat", 1000));
        let span = mp4_index_range(f.len() as u64, reader(&f)).unwrap();
        assert_eq!(span.offset, moov_off);
    }

    #[test]
    fn handles_64bit_mdat_size() {
        let mut f = boxed(b"ftyp", 16);
        let mdat_len = 16u64 + 2000;
        f.extend(1u32.to_be_bytes());
        f.extend(b"mdat");
        f.extend(mdat_len.to_be_bytes());
        f.extend(std::iter::repeat(0u8).take(2000));
        let moov_off = f.len() as u64;
        f.extend(boxed(b"moov", 64));
        let span = mp4_index_range(f.len() as u64, reader(&f)).unwrap();
        assert_eq!(span.offset, moov_off);
    }

    #[test]
    fn rejects_non_mp4_and_garbage() {
        let jpeg = [0xFFu8, 0xD8, 0xFF, 0xE1, 0, 0x10, b'E', b'x', b'i', b'f', 0, 0, 0, 0, 0, 0];
        assert_eq!(mp4_index_range(4096, reader(&jpeg)), None);
        // Box claiming to be larger than the file.
        let mut bad = 9_999_999u32.to_be_bytes().to_vec();
        bad.extend(b"ftyp");
        bad.extend([0u8; 8]);
        assert_eq!(mp4_index_range(16, reader(&bad)), None);
        // Zero-size box that never advances must not loop forever.
        let mut z = 8u32.to_be_bytes().to_vec();
        z.extend(b"ftyp");
        assert_eq!(mp4_index_range(8, reader(&z)), None);
    }

    #[test]
    fn type_checks() {
        assert!(is_isobmff_video("VID_2024.MP4"));
        assert!(is_thumbnail_source("IMG_1.HEIC"));
        assert!(!is_thumbnail_source("notes.txt"));
        assert!(!is_isobmff_video("noext"));
    }
}
