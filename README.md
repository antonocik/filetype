# filetype

[![CI](https://github.com/antonocik/filetype/actions/workflows/ci.yml/badge.svg)](https://github.com/antonocik/filetype/actions/workflows/ci.yml)

Identify a file from its first bytes, the way `file(1)` does it: magic numbers,
container subtypes, and a text fallback.

```
$ filetype /bin/ls
/bin/ls: ELF binary (application/x-elf)

$ filetype photo.png archive.zip notes.md
photo.png: PNG image (image/png)
archive.zip: ZIP archive (application/zip)
notes.md: text (text/plain)
```

No dependencies, ~50 formats, one binary.

## Install

```bash
cargo build --release
./target/release/filetype --help
```

## Usage

```bash
filetype <file>...          # one line per file
filetype --json <file>...   # JSON array, for scripts
filetype --extension <file> # just the extension
cat something | filetype - # read from stdin
```

Exit status is `0` when everything was identified, `1` when a file could not be
read, and `2` when a file was read but matched no known format. That makes
`filetype` usable in a pipeline where "unknown" matters.

## What it recognises

| Group | Formats |
| :--- | :--- |
| Images | PNG, JPEG, GIF, BMP, TIFF, ICO, WebP |
| Documents | PDF, PostScript, RTF, OLE2 (`.doc`), SQLite, ISO 9660 |
| Archives | ZIP, tar, gzip, bzip2, xz, zstd, lz4, 7-Zip, RAR, RPM, ar/deb |
| Executables | ELF, PE, Mach-O (32, 64, universal), WebAssembly, Java class, Dalvik |
| Media | MP4, QuickTime, AVI, Matroska/WebM, FLV, MP3, Ogg, FLAC, MIDI, WAV |
| Fonts | TrueType, OpenType, WOFF, WOFF2 |
| Captures | pcap, pcapng |
| Fallback | UTF-8 text, UTF-16 with a byte order mark |

Containers are checked properly rather than by their first four bytes: a `RIFF`
file is only reported as WebP, WAV or AVI after the subtype at offset 8 is read,
and an `MZ` header is only called a Windows executable when the PE signature is
where the DOS header says it is.

## What it does not do

- **No deep inspection.** It reads the header, not the whole file. A truncated PNG
  is still reported as a PNG.
- **No content heuristics beyond text.** It will not tell you that a ZIP is really
  a JAR, or that a `.exe` is packed.
- **The extension is a suggestion.** `.tar` and `.exe` are conventions, not facts.
- **Text detection is a guess.** The first 4 KiB are sampled for control bytes and
  valid UTF-8; a binary file that happens to look like text will be called text.

## Layout

```
src/lib.rs    the magic table, container checks and the text fallback
src/main.rs   argument handling and output (plain, --json, --extension)
tests/cli.rs  end-to-end runs against files written by the test
```

## Tests

```bash
cargo test
```

18 tests: one per format family in the library, plus integration tests that write a
real file to disk and run the built binary against it — including the exit codes,
stdin input and JSON output.

## License

MIT.
