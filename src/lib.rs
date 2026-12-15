//! Identify a file from its first bytes, the way `file(1)` does it.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub name: &'static str,
    pub extension: &'static str,
    pub mime: &'static str,
}

const fn kind(name: &'static str, extension: &'static str, mime: &'static str) -> Kind {
    Kind {
        name,
        extension,
        mime,
    }
}

/// Magic numbers that need nothing but a fixed offset.
const RULES: &[(usize, &[u8], Kind)] = &[
    (
        0,
        b"\x89PNG\r\n\x1a\n",
        kind("PNG image", "png", "image/png"),
    ),
    (0, b"\xff\xd8\xff", kind("JPEG image", "jpg", "image/jpeg")),
    (0, b"GIF87a", kind("GIF image", "gif", "image/gif")),
    (0, b"GIF89a", kind("GIF image", "gif", "image/gif")),
    (0, b"BM", kind("BMP image", "bmp", "image/bmp")),
    (0, b"II\x2a\x00", kind("TIFF image", "tif", "image/tiff")),
    (0, b"MM\x00\x2a", kind("TIFF image", "tif", "image/tiff")),
    (
        0,
        b"\x00\x00\x01\x00",
        kind("ICO icon", "ico", "image/x-icon"),
    ),
    (0, b"%PDF-", kind("PDF document", "pdf", "application/pdf")),
    (
        0,
        b"%!PS",
        kind("PostScript document", "ps", "application/postscript"),
    ),
    (0, b"{\\rtf", kind("RTF document", "rtf", "application/rtf")),
    (
        0,
        b"PK\x03\x04",
        kind("ZIP archive", "zip", "application/zip"),
    ),
    (
        0,
        b"PK\x05\x06",
        kind("ZIP archive (empty)", "zip", "application/zip"),
    ),
    (
        0,
        b"PK\x07\x08",
        kind("ZIP archive (spanned)", "zip", "application/zip"),
    ),
    (
        0,
        b"\x1f\x8b",
        kind("gzip compressed", "gz", "application/gzip"),
    ),
    (
        0,
        b"BZh",
        kind("bzip2 compressed", "bz2", "application/x-bzip2"),
    ),
    (
        0,
        b"\xfd7zXZ\x00",
        kind("xz compressed", "xz", "application/x-xz"),
    ),
    (
        0,
        b"\x28\xb5\x2f\xfd",
        kind("zstd compressed", "zst", "application/zstd"),
    ),
    (
        0,
        b"\x04\x22\x4d\x18",
        kind("lz4 compressed", "lz4", "application/x-lz4"),
    ),
    (
        0,
        b"7z\xbc\xaf\x27\x1c",
        kind("7-Zip archive", "7z", "application/x-7z-compressed"),
    ),
    (
        0,
        b"Rar!\x1a\x07",
        kind("RAR archive", "rar", "application/vnd.rar"),
    ),
    (
        0,
        b"\xed\xab\xee\xdb",
        kind("RPM package", "rpm", "application/x-rpm"),
    ),
    (
        0,
        b"!<arch>",
        kind(
            "ar archive (deb or static lib)",
            "a",
            "application/x-archive",
        ),
    ),
    (
        257,
        b"ustar",
        kind("tar archive", "tar", "application/x-tar"),
    ),
    (0, b"\x7fELF", kind("ELF binary", "", "application/x-elf")),
    (
        0,
        b"\x00asm",
        kind("WebAssembly module", "wasm", "application/wasm"),
    ),
    (
        0,
        b"\xca\xfe\xba\xbe",
        kind("Java class file", "class", "application/java-vm"),
    ),
    (
        0,
        b"SQLite format 3\x00",
        kind("SQLite database", "sqlite", "application/vnd.sqlite3"),
    ),
    (
        0,
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        kind("OLE2 compound document", "doc", "application/x-ole-storage"),
    ),
    (0, b"ID3", kind("MP3 audio", "mp3", "audio/mpeg")),
    (0, b"OggS", kind("Ogg container", "ogg", "application/ogg")),
    (0, b"fLaC", kind("FLAC audio", "flac", "audio/flac")),
    (0, b"MThd", kind("MIDI file", "mid", "audio/midi")),
    (
        0,
        b"\x1a\x45\xdf\xa3",
        kind("Matroska or WebM", "mkv", "video/x-matroska"),
    ),
    (0, b"FLV\x01", kind("Flash video", "flv", "video/x-flv")),
    (
        0,
        b"dex\n",
        kind("Dalvik executable", "dex", "application/x-dex"),
    ),
    (
        0,
        b"\xd4\xc3\xb2\xa1",
        kind(
            "pcap capture (little-endian)",
            "pcap",
            "application/vnd.tcpdump.pcap",
        ),
    ),
    (
        0,
        b"\xa1\xb2\xc3\xd4",
        kind(
            "pcap capture (big-endian)",
            "pcap",
            "application/vnd.tcpdump.pcap",
        ),
    ),
    (
        0,
        b"\x0a\x0d\x0d\x0a",
        kind("pcapng capture", "pcapng", "application/x-pcapng"),
    ),
    (0, b"wOFF", kind("WOFF font", "woff", "font/woff")),
    (0, b"wOF2", kind("WOFF2 font", "woff2", "font/woff2")),
    (0, b"OTTO", kind("OpenType font", "otf", "font/otf")),
    (
        0,
        b"\x00\x01\x00\x00",
        kind("TrueType font", "ttf", "font/ttf"),
    ),
    (
        0x8001,
        b"CD001",
        kind("ISO 9660 image", "iso", "application/x-iso9660-image"),
    ),
];

const MACHO_64: Kind = kind("Mach-O 64-bit binary", "", "application/x-mach-binary");
const MACHO_32: Kind = kind("Mach-O 32-bit binary", "", "application/x-mach-binary");
const MACHO_FAT: Kind = kind("Mach-O universal binary", "", "application/x-mach-binary");
const PE: Kind = kind(
    "PE executable (Windows)",
    "exe",
    "application/vnd.microsoft.portable-executable",
);
const TEXT: Kind = kind("text", "txt", "text/plain");

/// What the file looks like, judged only by its bytes.
pub fn detect(bytes: &[u8]) -> Option<Kind> {
    if let Some(found) = container(bytes) {
        return Some(found);
    }
    for &(offset, magic, found) in RULES {
        if at(bytes, offset, magic) {
            return Some(found);
        }
    }
    if is_probably_text(bytes) {
        return Some(TEXT);
    }
    None
}

/// Formats whose magic number is only the start of the story.
fn container(bytes: &[u8]) -> Option<Kind> {
    if at(bytes, 0, b"RIFF") {
        return Some(match bytes.get(8..12)? {
            b"WEBP" => kind("WebP image", "webp", "image/webp"),
            b"WAVE" => kind("WAV audio", "wav", "audio/wav"),
            b"AVI " => kind("AVI video", "avi", "video/x-msvideo"),
            _ => kind("RIFF container", "riff", "application/x-riff"),
        });
    }

    if at(bytes, 4, b"ftyp") {
        return Some(match bytes.get(8..12)? {
            b"qt  " => kind("QuickTime movie", "mov", "video/quicktime"),
            _ => kind("MP4 media", "mp4", "video/mp4"),
        });
    }

    if at(bytes, 0, b"MZ") && looks_like_pe(bytes) {
        return Some(PE);
    }

    let magic = bytes.get(0..4)?;
    match magic {
        [0xfe, 0xed, 0xfa, 0xce] | [0xce, 0xfa, 0xed, 0xfe] => Some(MACHO_32),
        [0xfe, 0xed, 0xfa, 0xcf] | [0xcf, 0xfa, 0xed, 0xfe] => Some(MACHO_64),
        [0xca, 0xfe, 0xba, 0xbe] => Some(MACHO_FAT),
        [0xbe, 0xba, 0xfe, 0xca] => Some(MACHO_FAT),
        _ => None,
    }
}

/// An MZ header alone is DOS; only the PE signature makes it a Windows binary.
fn looks_like_pe(bytes: &[u8]) -> bool {
    let Some(raw) = bytes.get(0x3c..0x40) else {
        return false;
    };
    let offset = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    at(bytes, offset, b"PE\0\0")
}

fn at(bytes: &[u8], offset: usize, magic: &[u8]) -> bool {
    bytes
        .get(offset..offset + magic.len())
        .map(|slice| slice == magic)
        .unwrap_or(false)
}

/// Text is a guess, so only the first block is sampled.
fn is_probably_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if at(bytes, 0, b"\xff\xfe") || at(bytes, 0, b"\xfe\xff") {
        return true; // UTF-16 with a byte order mark
    }
    let sample = &bytes[..bytes.len().min(4096)];
    if sample.contains(&0) {
        return false;
    }
    let printable = sample
        .iter()
        .filter(|&&byte| matches!(byte, b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
        .count();
    printable * 10 >= sample.len() * 9 && std::str::from_utf8(sample).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(bytes: &[u8]) -> &'static str {
        detect(bytes).map(|found| found.name).unwrap_or("unknown")
    }

    #[test]
    fn detects_common_images() {
        assert_eq!(name(b"\x89PNG\r\n\x1a\n\x00\x00"), "PNG image");
        assert_eq!(name(b"\xff\xd8\xff\xe0"), "JPEG image");
        assert_eq!(name(b"GIF89a...."), "GIF image");
        assert_eq!(name(b"BM\x00\x00"), "BMP image");
    }

    #[test]
    fn reads_riff_subtypes() {
        assert_eq!(name(b"RIFF\x24\x00\x00\x00WEBPVP8 "), "WebP image");
        assert_eq!(name(b"RIFF\x24\x00\x00\x00WAVEfmt "), "WAV audio");
        assert_eq!(name(b"RIFF\x24\x00\x00\x00AVI LIST"), "AVI video");
    }

    #[test]
    fn reads_mp4_and_quicktime_brands() {
        assert_eq!(name(b"\x00\x00\x00\x18ftypisom"), "MP4 media");
        assert_eq!(name(b"\x00\x00\x00\x14ftypqt  "), "QuickTime movie");
    }

    #[test]
    fn separates_pe_from_plain_dos() {
        let mut dos = vec![0u8; 0x80];
        dos[0..2].copy_from_slice(b"MZ");
        dos[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        assert_eq!(
            name(&dos),
            "unknown",
            "MZ without PE signature is not an exe"
        );

        dos[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert_eq!(name(&dos), "PE executable (Windows)");
    }

    #[test]
    fn detects_archives_and_compression() {
        assert_eq!(name(b"PK\x03\x04rest"), "ZIP archive");
        assert_eq!(name(b"\x1f\x8b\x08\x00"), "gzip compressed");
        assert_eq!(name(b"7z\xbc\xaf\x27\x1c"), "7-Zip archive");
        assert_eq!(name(b"BZh9"), "bzip2 compressed");
    }

    #[test]
    fn detects_tar_at_its_offset() {
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(name(&tar), "tar archive");
    }

    #[test]
    fn detects_executables() {
        assert_eq!(name(b"\x7fELF\x02\x01\x01"), "ELF binary");
        assert_eq!(name(b"\x00asm\x01\x00\x00\x00"), "WebAssembly module");
        assert_eq!(name(b"\xcf\xfa\xed\xfe...."), "Mach-O 64-bit binary");
    }

    #[test]
    fn detects_databases_and_documents() {
        assert_eq!(name(b"SQLite format 3\x00rest"), "SQLite database");
        assert_eq!(name(b"%PDF-1.7"), "PDF document");
        assert_eq!(name(b"{\\rtf1\\ansi"), "RTF document");
    }

    #[test]
    fn recognises_plain_text() {
        assert_eq!(name(b"hello world\n"), "text");
        assert_eq!(name(b""), "unknown");
    }

    #[test]
    fn binary_data_is_not_called_text() {
        assert_eq!(name(&[0x00, 0x01, 0x02, 0x03]), "unknown");
        assert_eq!(name(&[0xff, 0x00, 0xfe, 0x00]), "unknown");
    }

    #[test]
    fn every_rule_has_a_usable_shape() {
        for &(offset, magic, found) in RULES {
            assert!(!magic.is_empty(), "{} has an empty magic", found.name);
            // ISO 9660 keeps its signature at 0x8001, so the bound is the deepest rule we ship.
            assert!(
                offset + magic.len() <= 0x8100,
                "{} sits too deep",
                found.name
            );
            assert!(!found.mime.is_empty(), "{} has no mime type", found.name);
        }
    }
}
