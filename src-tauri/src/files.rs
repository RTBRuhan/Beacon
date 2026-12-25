//! Browsing and the everyday file operations. Nothing here ever overwrites a file.

use std::fs;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, MoveFileExW, MOVE_FILE_FLAGS};
use windows::Win32::UI::Shell::{
    SHFileOperationW, ShellExecuteW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_SILENT, FOF_WANTNUKEWARNING, FO_DELETE,
    SHFILEOPSTRUCTW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::policy::unique_copy_name;
use crate::winutil::wide;

const HIDDEN_OR_SYSTEM: u32 = 0x2 | 0x4;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
const NOT_SAME_DEVICE: i32 = 17;
const RUNNABLE: &[&str] = &[
    "exe", "com", "scr", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "msi", "msp", "msc",
    "cpl", "hta", "jar", "reg", "lnk", "url", "appref-ms", "application", "settingcontent-ms", "chm", "diagcab",
    "library-ms", "search-ms", "scf", "inf", "wsc", "psm1", "py", "pyw", "msix", "msixbundle", "appx", "appxbundle",
    "iso", "img", "vhd", "vhdx", "xll", "vsix",
];

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<u64>,
    pub hidden: bool,
    #[serde(skip)]
    pub link: bool,
}

#[derive(Debug, serde::Serialize)]
pub struct FsError {
    /// "denied", "missing", "confirm" or "other".
    pub code: &'static str,
    pub message: String,
}

impl FsError {
    pub fn other(message: impl Into<String>) -> Self {
        FsError { code: "other", message: message.into() }
    }

    fn confirm(message: impl Into<String>) -> Self {
        FsError { code: "confirm", message: message.into() }
    }
}

impl From<io::Error> for FsError {
    fn from(error: io::Error) -> Self {
        // 5 = access denied, 86 = bad password, 1219/1326 = sign-in needed or refused.
        match (error.kind(), error.raw_os_error()) {
            (_, Some(5 | 86 | 1219 | 1326)) => {
                FsError { code: "denied", message: "You don't have permission to open this.".into() }
            }
            (io::ErrorKind::NotFound, _) => FsError { code: "missing", message: "This no longer exists.".into() },
            (_, Some(32)) => FsError::other("The file is open in another program. Close it and try again."),
            (_, Some(112)) => FsError::other("There is not enough space on the drive."),
            _ => FsError::other(error.to_string()),
        }
    }
}

pub type FsResult<T> = Result<T, FsError>;

pub fn drive_type(root: &str) -> u32 {
    let root = wide(root);
    unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) }
}

fn root_of(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    (bytes.len() >= 2 && bytes[1] == b':').then(|| format!(r"{}\", &path[..2]))
}

/// A UNC path or a mapped network drive.
pub fn is_network(path: &str) -> bool {
    path.starts_with(r"\\") || root_of(path).is_some_and(|root| drive_type(&root) == DRIVE_REMOTE)
}

/// Only fixed local drives reliably have a Recycle Bin.
pub fn has_recycle_bin(path: &str) -> bool {
    root_of(path).is_some_and(|root| drive_type(&root) == DRIVE_FIXED)
}

pub fn list(folder: &str) -> FsResult<Vec<Entry>> {
    let mut entries = Vec::new();
    for item in fs::read_dir(folder)? {
        let item = item?;
        // A file can vanish or be locked while we read; skip that one item only.
        let Ok(mut meta) = item.metadata() else { continue };
        let hidden = meta.file_attributes() & HIDDEN_OR_SYSTEM != 0;
        let link = meta.file_type().is_symlink();
        if link {
            if let Ok(target) = fs::metadata(item.path()) {
                meta = target;
            }
        }
        entries.push(Entry {
            name: item.file_name().to_string_lossy().into_owned(),
            path: item.path().to_string_lossy().into_owned(),
            is_dir: meta.is_dir(),
            size: if meta.is_dir() { 0 } else { meta.len() },
            modified: meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as u64),
            hidden,
            link,
        });
    }
    Ok(entries)
}

pub fn check_file_name(name: &str) -> FsResult<()> {
    const RESERVED: &[&str] = &["con", "prn", "aux", "nul"];
    let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_lowercase();
    let numbered_device = stem.len() == 4
        && (stem.starts_with("com") || stem.starts_with("lpt"))
        && stem.ends_with(|c: char| c.is_ascii_digit());
    if name.is_empty() || name.ends_with(['.', ' ']) {
        Err(FsError::other("A name cannot be empty or end with a dot or space."))
    } else if name.chars().any(|c| c.is_control() || r#"<>:"/\|?*"#.contains(c)) {
        Err(FsError::other(r#"A name cannot contain any of these: < > : " / \ | ? *"#))
    } else if RESERVED.contains(&stem.as_str()) || numbered_device {
        Err(FsError::other("Windows reserves that name. Choose another."))
    } else {
        Ok(())
    }
}

fn free_name(folder: &Path, name: &str, is_dir: bool) -> PathBuf {
    folder.join(unique_copy_name(name, is_dir, |n| folder.join(n).symlink_metadata().is_ok()))
}

pub fn new_folder(parent: &str, name: &str) -> FsResult<String> {
    check_file_name(name)?;
    let target = free_name(Path::new(parent), name, true);
    fs::create_dir(&target)?;
    Ok(target.to_string_lossy().into_owned())
}

/// Moves without the "replace existing" flag that `std::fs::rename` uses.
fn move_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (wide(&from.to_string_lossy()), wide(&to.to_string_lossy()));
    unsafe { MoveFileExW(PCWSTR(from.as_ptr()), PCWSTR(to.as_ptr()), MOVE_FILE_FLAGS(0)) }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
}

pub fn rename(path: &str, new_name: &str) -> FsResult<String> {
    check_file_name(new_name)?;
    let from = Path::new(path);
    let parent = from.parent().ok_or_else(|| FsError::other("A drive cannot be renamed here."))?;
    let to = parent.join(new_name);
    let same_item = from.file_name().is_some_and(|n| n.to_string_lossy().to_lowercase() == new_name.to_lowercase());
    if !same_item && to.symlink_metadata().is_ok() {
        return Err(FsError::other("Something with that name is already here."));
    }
    move_no_replace(from, &to)?;
    Ok(to.to_string_lossy().into_owned())
}

/// Copies one item to a path that must not exist. Links are not followed; they are reported.
fn copy_tree(from: &Path, to: &Path, skipped: &mut Vec<String>) -> FsResult<()> {
    let meta = from.symlink_metadata()?;
    if meta.file_type().is_symlink() {
        skipped.push(from.to_string_lossy().into_owned());
    } else if meta.is_dir() {
        fs::create_dir(to)?;
        for item in fs::read_dir(from)? {
            let item = item?;
            copy_tree(&item.path(), &to.join(item.file_name()), skipped)?;
        }
    } else {
        copy_new_file(from, to)?;
    }
    Ok(())
}

fn copy_new_file(from: &Path, to: &Path) -> io::Result<()> {
    use windows::Win32::Storage::FileSystem::CopyFileW;
    let (from, to) = (wide(&from.to_string_lossy()), wide(&to.to_string_lossy()));
    // `true` = fail if the destination exists.
    unsafe { CopyFileW(PCWSTR(from.as_ptr()), PCWSTR(to.as_ptr()), true) }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
}

fn delete_permanently(path: &Path) -> io::Result<()> {
    let meta = path.symlink_metadata()?;
    if meta.file_type().is_symlink() {
        // Removes the link only, never what it points to.
        fs::remove_dir(path).or_else(|_| fs::remove_file(path))
    } else if meta.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

#[derive(Debug, serde::Serialize)]
pub struct Failure {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Default, serde::Serialize)]
pub struct PasteReport {
    pub done: usize,
    /// Links that were not copied.
    pub skipped: Vec<String>,
    pub failed: Vec<Failure>,
    /// Sources that are still (at least partly) where they were.
    pub remaining: Vec<String>,
}

/// Returns false when the source is deliberately left in place.
fn paste_one(source: &Path, folder: &Path, cut: bool, skipped: &mut Vec<String>) -> FsResult<bool> {
    let name = source.file_name().ok_or_else(|| FsError::other("A whole drive cannot be pasted."))?;
    let is_dir = source.symlink_metadata()?.is_dir();
    if cut && source.parent() == Some(folder) {
        return Ok(true);
    }
    if is_dir && fs::canonicalize(folder)?.starts_with(fs::canonicalize(source)?) {
        return Err(FsError::other("A folder cannot be pasted into itself."));
    }
    let target = free_name(folder, &name.to_string_lossy(), is_dir);
    if cut {
        match move_no_replace(source, &target) {
            Ok(()) => return Ok(true),
            // Another drive: copy first, remove the original only after a complete copy.
            Err(e) if e.raw_os_error() == Some(NOT_SAME_DEVICE) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let skipped_before = skipped.len();
    copy_tree(source, &target, skipped)?;
    let complete = skipped.len() == skipped_before;
    if cut && complete {
        delete_permanently(source)?;
    }
    Ok(!cut || complete)
}

/// Pastes every item it can; one that fails does not stop the others.
pub fn paste(sources: &[String], folder: &str, cut: bool) -> FsResult<PasteReport> {
    if !Path::new(folder).is_dir() {
        return Err(FsError::other("The folder to paste into no longer exists."));
    }
    let mut report = PasteReport::default();
    for source in sources {
        match paste_one(Path::new(source), Path::new(folder), cut, &mut report.skipped) {
            Ok(finished) => {
                report.done += 1;
                if !finished {
                    report.remaining.push(source.clone());
                }
            }
            Err(error) => {
                report.failed.push(Failure { path: source.clone(), message: error.message });
                report.remaining.push(source.clone());
            }
        }
    }
    Ok(report)
}

fn recycle(paths: &[&String]) -> FsResult<()> {
    // The list is null-separated and ends with an extra null.
    let mut from: Vec<u16> = paths.iter().flat_map(|p| wide(p)).collect();
    from.push(0);
    let mut operation = SHFILEOPSTRUCTW {
        wFunc: FO_DELETE,
        pFrom: PCWSTR(from.as_ptr()),
        fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_WANTNUKEWARNING).0 as u16,
        ..Default::default()
    };
    let status = unsafe { SHFileOperationW(&mut operation) };
    if status != 0 || operation.fAnyOperationsAborted.as_bool() {
        return Err(FsError::other("Windows could not move everything to the Recycle Bin."));
    }
    Ok(())
}

/// Local items go to the Recycle Bin. Where there is none, `confirmed` must be true.
pub fn delete(paths: &[String], confirmed: bool) -> FsResult<()> {
    if paths.iter().any(|p| Path::new(p).parent().is_none()) {
        return Err(FsError::other("A whole drive or shared folder root cannot be deleted."));
    }
    let (recyclable, permanent): (Vec<&String>, Vec<&String>) = paths.iter().partition(|p| has_recycle_bin(p));
    if !permanent.is_empty() && !confirmed {
        let place = if permanent.iter().any(|p| is_network(p)) { "a network location" } else { "this drive" };
        return Err(FsError::confirm(format!("On {place}, deleting is permanent. There is no Recycle Bin.")));
    }
    for path in permanent {
        delete_permanently(Path::new(path))?;
    }
    if !recyclable.is_empty() {
        recycle(&recyclable)?;
    }
    Ok(())
}

fn can_run_code(path: &str) -> bool {
    let trimmed = path.trim_end_matches(['.', ' ']);
    Path::new(trimmed)
        .extension()
        .is_some_and(|e| RUNNABLE.contains(&e.to_string_lossy().to_lowercase().as_str()))
}

/// Opens with the default app. Programs and scripts from the network ask first.
pub fn open(path: &str, confirmed: bool) -> FsResult<()> {
    if !confirmed && can_run_code(path) && is_network(path) {
        return Err(FsError::confirm(
            "This is a program or script from another computer. Running it could harm this PC.",
        ));
    }
    let (verb, file) = (wide("open"), wide(path));
    let result = unsafe {
        ShellExecuteW(None, PCWSTR(verb.as_ptr()), PCWSTR(file.as_ptr()), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL)
    };
    // ShellExecute reports failure with a value of 32 or less.
    if result.0 as usize <= 32 {
        return Err(FsError::other("Windows could not open this file."));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    fn path_text(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn pasting_a_copy_never_overwrites() {
        let dir = TempDir::new("copy");
        let source = dir.file("a.txt", "new");
        let target = dir.folder("out");
        fs::write(target.join("a.txt"), "old").unwrap();
        let report = paste(&[path_text(&source)], &path_text(&target), false).unwrap();
        assert_eq!(report.done, 1);
        assert_eq!(fs::read_to_string(target.join("a.txt")).unwrap(), "old");
        assert_eq!(fs::read_to_string(target.join("a (2).txt")).unwrap(), "new");
        assert!(source.exists());
    }

    #[test]
    fn copies_folders_and_refuses_copying_into_itself() {
        let dir = TempDir::new("tree");
        let folder = dir.folder("photos");
        fs::create_dir(folder.join("inner")).unwrap();
        fs::write(folder.join("inner").join("x"), "1").unwrap();
        let other = dir.folder("other");
        paste(&[path_text(&folder)], &path_text(&other), false).unwrap();
        assert!(other.join("photos").join("inner").join("x").exists());
        let report = paste(&[path_text(&folder)], &path_text(&folder.join("inner")), false).unwrap();
        assert_eq!((report.done, report.failed.len()), (0, 1));
    }

    #[test]
    fn cut_and_paste_moves() {
        let dir = TempDir::new("cut");
        let source = dir.file("m.txt", "m");
        let target = dir.folder("to");
        paste(&[path_text(&source)], &path_text(&target), true).unwrap();
        assert!(!source.exists() && target.join("m.txt").exists());
    }

    #[test]
    fn a_locked_file_does_not_stop_the_others_and_stays_to_retry() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = TempDir::new("locked");
        let sources: Vec<String> = ["1", "2", "3"].iter().map(|n| path_text(&dir.file(n, n))).collect();
        let target = dir.folder("to");
        // Sharing mode 0: nothing else may touch the second file.
        let lock = fs::OpenOptions::new().read(true).share_mode(0).open(&sources[1]).unwrap();
        let report = paste(&sources, &path_text(&target), true).unwrap();
        assert_eq!((report.done, report.failed.len()), (2, 1));
        assert_eq!(report.remaining, [sources[1].clone()]);
        assert!(target.join("1").exists() && target.join("3").exists());
        drop(lock);
        let retry = paste(&report.remaining, &path_text(&target), true).unwrap();
        assert!(retry.failed.is_empty() && retry.remaining.is_empty() && target.join("2").exists());
    }

    #[test]
    fn rename_and_new_folder_do_not_replace_anything() {
        let dir = TempDir::new("rename");
        let a = dir.file("a.txt", "a");
        dir.file("b.txt", "b");
        assert!(rename(&path_text(&a), "b.txt").is_err());
        assert!(rename(&path_text(&a), r"..\c.txt").is_err());
        assert!(rename(&path_text(&a), "A.TXT").is_ok());
        let first = new_folder(&path_text(dir.path()), "New folder").unwrap();
        let second = new_folder(&path_text(dir.path()), "New folder").unwrap();
        assert_ne!(first, second);
        assert!(second.ends_with("New folder (2)"));
    }

    #[test]
    fn deleting_locally_uses_the_recycle_bin() {
        let dir = TempDir::new("recycle");
        let file = dir.file("beacon-test-recycle.txt", "safe to empty");
        delete(&[path_text(&file)], false).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn network_delete_needs_confirmation() {
        let error = delete(&[r"\\nowhere\share\file.txt".into()], false).unwrap_err();
        assert_eq!(error.code, "confirm");
        assert!(error.message.contains("permanent"));
    }

    #[test]
    fn network_programs_need_confirmation() {
        let error = open(r"\\nowhere\share\setup.EXE", false).unwrap_err();
        assert_eq!(error.code, "confirm");
        assert!(can_run_code(r"x\run.bat. "));
        assert!(!can_run_code("photo.jpg"));
    }

    #[test]
    fn listing_reports_folders_and_sizes() {
        let dir = TempDir::new("list");
        dir.folder("sub");
        dir.file("five.bin", "12345");
        let mut entries = list(&path_text(dir.path())).unwrap();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!((entries[0].name.as_str(), entries[0].size, entries[0].is_dir), ("five.bin", 5, false));
        assert!(entries[1].is_dir);
    }

    #[test]
    fn reserved_names_are_refused() {
        for bad in ["", "CON", "com1.txt", "a.", "a?b", r"a\b"] {
            assert!(check_file_name(bad).is_err(), "{bad:?}");
        }
        assert!(check_file_name("common.txt").is_ok());
    }
}
