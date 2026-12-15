use std::io::{Read, Write};
use std::process::ExitCode;

const USAGE: &str = "\
filetype - identify a file from its bytes

USAGE:
    filetype [options] <file>...
    cat something | filetype -

OPTIONS:
    --json      print one JSON array instead of one line per file
    --extension print only the usual extension

EXIT STATUS:
    0  every file was identified
    1  a file could not be read
    2  a file was identified but matches no known format
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let json = args.iter().any(|arg| arg == "--json");
    let extension_only = args.iter().any(|arg| arg == "--extension");
    let files: Vec<&String> = args.iter().filter(|arg| !arg.starts_with("--")).collect();
    if files.is_empty() {
        eprintln!("filetype: no file given");
        return ExitCode::FAILURE;
    }

    let mut rows: Vec<(String, Option<filetype::Kind>)> = Vec::new();
    let mut unreadable = false;
    let mut unidentified = false;

    for path in files {
        match read(path) {
            Ok(bytes) => {
                let found = filetype::detect(&bytes);
                unidentified |= found.is_none();
                rows.push(((*path).clone(), found));
            }
            Err(error) => {
                eprintln!("filetype: {path}: {error}");
                unreadable = true;
            }
        }
    }

    if json {
        let body: Vec<String> = rows
            .iter()
            .map(|(path, found)| match found {
                Some(kind) => format!(
                    "{{\"path\":\"{}\",\"name\":\"{}\",\"mime\":\"{}\",\"extension\":\"{}\"}}",
                    escape(path),
                    escape(kind.name),
                    escape(kind.mime),
                    escape(kind.extension)
                ),
                None => format!("{{\"path\":\"{}\",\"name\":null}}", escape(path)),
            })
            .collect();
        emit(&format!("[{}]", body.join(",")));
    } else {
        for (path, found) in &rows {
            match found {
                Some(kind) if extension_only => emit(kind.extension),
                Some(kind) => emit(&format!("{path}: {} ({})", kind.name, kind.mime)),
                None => emit(&format!("{path}: unknown, no magic number matched")),
            }
        }
    }

    if unreadable {
        ExitCode::from(1)
    } else if unidentified {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn read(path: &str) -> std::io::Result<Vec<u8>> {
    if path == "-" {
        let mut buffer = Vec::new();
        std::io::stdin().read_to_end(&mut buffer)?;
        return Ok(buffer);
    }
    std::fs::read(path)
}

fn emit(text: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(error) = writeln!(stdout, "{text}") {
        if error.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
    }
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out
}
