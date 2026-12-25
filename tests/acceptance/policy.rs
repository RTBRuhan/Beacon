//! Acceptance tests for Beacon's security policy. The builder must not edit this file.
use beacon_lib::policy::*;
use std::path::{Path, PathBuf};

fn env() -> Env {
    Env {
        windows: PathBuf::from(r"C:\Windows"),
        program_files: vec![PathBuf::from(r"C:\Program Files"), PathBuf::from(r"C:\Program Files (x86)")],
        program_data: PathBuf::from(r"C:\ProgramData"),
        users_root: PathBuf::from(r"C:\Users"),
        app_dir: PathBuf::from(r"D:\Tools\Beacon"),
    }
}
fn ok(p: &str) -> bool { check_share_path(Path::new(p), &env()).is_ok() }

#[test]
fn ordinary_folders_can_be_shared() {
    for p in [r"D:\Seeds", r"D:\RTB Share", r"C:\Users\Sam\Documents", r"C:\Users\Sam\Desktop\Photos", r"F:\My_Lab\Sandbox", r"D:\Tools\BeaconFiles"] {
        assert!(ok(p), "{p} should be allowed");
    }
}

#[test]
fn dangerous_folders_are_refused() {
    for p in [
        r"C:\", r"D:\", r"D:", r"C:\Windows", r"c:\windows\System32", r"C:\WINDOWS.\x", r"C:\Program Files", r"C:\Program Files (x86)\App",
        r"C:\ProgramData\x", r"C:\Users", r"C:\Users\Sam", r"c:\users\sam\", r"C:\Users\Sam\AppData", r"C:\Users\Sam\AppData\Local\Temp",
        r"D:\$Recycle.Bin", r"D:\System Volume Information", r"C:\Recovery\x",
        r"\\server\share\x", r"\\?\C:\Windows", r"relative\folder", r"", r"D:\a\..\..\Windows",
        r"D:\Tools", r"D:\Tools\Beacon", r"d:\tools\beacon\beacon-data",
    ] {
        assert!(!ok(p), "{p:?} must be refused");
    }
}

#[test]
fn share_names() {
    for n in ["Photos", "RTB Share", "Work 2026", "a-b_c.d"] { assert!(check_share_name(n).is_ok(), "{n}"); }
    let long = "x".repeat(81);
    for n in ["", " x", "x ", "a\\b", "a/b", "a\"b", "a:b", "a|b", "a*b", "a?b", "a<b", "x$", "C$", "ADMIN$", "IPC$", "a\nb", "%TEMP%", long.as_str()] {
        assert!(check_share_name(n).is_err(), "{n:?} must be refused");
    }
}

#[test]
fn suggested_names_are_valid_and_unique() {
    let existing = vec!["Photos".to_string(), "photos (2)".to_string()];
    let s = suggest_share_name("Photos", &existing);
    assert!(check_share_name(&s).is_ok());
    assert!(!existing.iter().any(|e| e.eq_ignore_ascii_case(&s)));
    for f in ["", "$$$", "a:b|c", &"y".repeat(200)] {
        assert!(check_share_name(&suggest_share_name(f, &[])).is_ok(), "{f:?}");
    }
}

#[test]
fn paste_never_overwrites() {
    let taken = |n: &str| ["a.txt", "a (2).txt", "v1.5", ".env"].iter().any(|t| t.eq_ignore_ascii_case(n));
    assert_eq!(unique_copy_name("b.txt", false, taken), "b.txt");
    assert_eq!(unique_copy_name("a.txt", false, taken), "a (3).txt");
    assert_eq!(unique_copy_name("v1.5", true, taken), "v1.5 (2)");
    assert_eq!(unique_copy_name(".env", false, taken), ".env (2)");
}

#[test]
fn risk_levels() {
    let ace = |sid: &str, access| Ace { sid: sid.into(), access, allow: true };
    assert_eq!(risk_of_share(&[ace("S-1-1-0", Access::Full)]), Risk::High);
    assert_eq!(risk_of_share(&[ace("S-1-1-0", Access::Change)]), Risk::High);
    assert_eq!(risk_of_share(&[ace("S-1-5-7", Access::Full)]), Risk::High);
    assert_eq!(risk_of_share(&[ace("S-1-5-32-546", Access::Change)]), Risk::High);
    assert_eq!(risk_of_share(&[ace("S-1-1-0", Access::Read)]), Risk::Medium);
    assert_eq!(risk_of_share(&[ace("S-1-5-21-1-2-3-1001", Access::Full)]), Risk::Ok);
}
