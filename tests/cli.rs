//! The binary's command-line behaviour.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tinyresocks"))
}

/// A fresh scratch directory, removed on drop even if the test panics.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("tinyresocks-cli-{}-{nanos}", std::process::id()));
        // create_dir, not create_dir_all: never reuse a leftover directory.
        std::fs::create_dir(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

#[test]
fn config_test_accepts_example() {
    let example = concat!(env!("CARGO_MANIFEST_DIR"), "/redsocks.conf.example");
    let out = bin().args(["-t", "-c", example]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn config_test_reports_line() {
    let dir = TempDir::new();
    let conf = dir.path().join("bad.conf");
    std::fs::write(&conf, "base {\n redirector = generic;\n}\nredsocks {\n type = gopher;\n}\n").unwrap();
    let out = bin().arg("-t").arg("-c").arg(&conf).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("file parsing error at line "), "{stderr}");
}

#[test]
fn missing_config() {
    let out = bin().args(["-c", "/nonexistent/redsocks.conf"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("Unable to open config file"));
}

#[test]
fn version_and_help() {
    let out = bin().arg("-v").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("tinyresocks/"));
    let out = bin().arg("-h").output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("Usage:"));
    assert_eq!(bin().arg("-z").output().unwrap().status.code(), Some(1));
}
