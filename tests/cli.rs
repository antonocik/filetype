use std::path::PathBuf;
use std::process::Command;

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_filetype"))
}

fn run(args: &[&str]) -> (String, String, i32) {
    let output = Command::new(binary()).args(args).output().expect("runs");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap_or(-1),
    )
}

fn temp_file(name: &str, contents: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!("filetype-test-{name}"));
    std::fs::write(&path, contents).expect("write fixture");
    path
}

#[test]
fn identifies_a_png() {
    let path = temp_file("a.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR");
    let (stdout, _, code) = run(&[path.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("PNG image"), "got: {stdout}");
    assert!(stdout.contains("image/png"));
    std::fs::remove_file(path).ok();
}

#[test]
fn reports_unknown_with_exit_code_two() {
    let path = temp_file("blob.bin", &[0x00, 0x11, 0x22, 0x33, 0x00, 0xff]);
    let (stdout, _, code) = run(&[path.to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(stdout.contains("unknown"), "got: {stdout}");
    std::fs::remove_file(path).ok();
}

#[test]
fn prints_json_on_request() {
    let path = temp_file("b.zip", b"PK\x03\x04payload");
    let (stdout, _, code) = run(&["--json", path.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(stdout.trim().starts_with('['), "got: {stdout}");
    assert!(stdout.contains("\"name\":\"ZIP archive\""), "got: {stdout}");
    assert!(stdout.contains("\"mime\":\"application/zip\""));
    std::fs::remove_file(path).ok();
}

#[test]
fn extension_only_mode() {
    let path = temp_file("c.pdf", b"%PDF-1.4\n");
    let (stdout, _, code) = run(&["--extension", path.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert_eq!(stdout.trim(), "pdf");
    std::fs::remove_file(path).ok();
}

#[test]
fn missing_file_exits_one() {
    let (_, stderr, code) = run(&["/nonexistent/filetype-test"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("filetype:"), "got: {stderr}");
}

#[test]
fn handles_several_files_in_one_run() {
    let png = temp_file("d.png", b"\x89PNG\r\n\x1a\n");
    let gz = temp_file("d.gz", b"\x1f\x8b\x08\x00");
    let (stdout, _, code) = run(&[png.to_str().unwrap(), gz.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert_eq!(stdout.lines().count(), 2, "got: {stdout}");
    std::fs::remove_file(png).ok();
    std::fs::remove_file(gz).ok();
}

#[test]
fn reads_from_stdin() {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new(binary())
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(b"GIF89a\x01\x00")
        .expect("write");
    let output = child.wait_with_output().expect("wait");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("GIF image"), "got: {stdout}");
}
