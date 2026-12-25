//! Resolving real folders and building the sharing policy for this PC.

use std::path::{Path, PathBuf};

use windows::core::GUID;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86,
    FOLDERID_UserProfiles, FOLDERID_Windows, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
};

use crate::files::drive_type;
use crate::policy::{check_share_path, Env, Refusal};
use crate::winutil::text_at;

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_RAMDISK: u32 = 6;

/// Asks Windows for a standard folder. Environment variables are not trusted for this.
pub fn known_folder(id: &GUID) -> Option<PathBuf> {
    unsafe {
        let raw = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let text = text_at(raw);
        CoTaskMemFree(Some(raw.0 as *const _));
        Some(text.into())
    }
}

/// Removes the `\\?\` prefix that `canonicalize` adds to drive paths.
fn plain(path: &Path) -> Option<PathBuf> {
    let text = path.to_str()?;
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.starts_with("UNC\\") => None,
        Some(rest) => Some(rest.into()),
        None => Some(text.into()),
    }
}

/// The folder Beacon.exe runs from.
pub fn app_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let real = std::fs::canonicalize(&exe).map_err(|e| e.to_string())?;
    let folder = real.parent().ok_or("Beacon has no folder")?;
    plain(folder).ok_or_else(|| "Beacon cannot run from a network location.".to_string())
}

fn written_env() -> Result<Env, String> {
    let required = |id: &GUID| known_folder(id).ok_or_else(|| "Could not locate Windows folders.".to_string());
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(Env {
        windows: required(&FOLDERID_Windows)?,
        program_files: [FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_ProgramFilesX64]
            .iter()
            .filter_map(known_folder)
            .collect(),
        program_data: required(&FOLDERID_ProgramData)?,
        users_root: required(&FOLDERID_UserProfiles)?,
        app_dir: exe.parent().ok_or("Beacon has no folder")?.into(),
    })
}

/// Follows every link. `None` when the folder cannot be resolved to a drive on this PC.
pub fn real_path(path: &Path) -> Option<PathBuf> {
    plain(&std::fs::canonicalize(path).ok()?)
}

/// The sharing rules for this PC. Protected places are compared both as Windows names them and
/// where they really are, because any of them may be a link to another drive.
pub struct Policy {
    written: Env,
    real: Env,
    /// Where accounts under the Users folder that are links actually live.
    moved_profiles: Vec<PathBuf>,
}

impl Policy {
    pub fn new(written: Env) -> Result<Policy, String> {
        let resolve = |path: &PathBuf| {
            real_path(path).ok_or_else(|| format!("Could not check the protected folder {}.", path.display()))
        };
        let real = Env {
            windows: resolve(&written.windows)?,
            program_files: written.program_files.iter().map(resolve).collect::<Result<_, _>>()?,
            program_data: resolve(&written.program_data)?,
            users_root: resolve(&written.users_root)?,
            app_dir: resolve(&written.app_dir)?,
        };
        let moved_profiles = std::fs::read_dir(&real.users_root)
            .map_err(|e| format!("Could not check the user accounts: {e}"))?
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_symlink()))
            // A link that leads nowhere protects nothing.
            .filter_map(|entry| real_path(&entry.path()))
            .collect();
        Ok(Policy { written, real, moved_profiles })
    }

    /// This PC's rules.
    pub fn current() -> Result<Policy, String> {
        Policy::new(written_env()?)
    }

    /// The reason this resolved folder must not be shared, if there is one.
    pub fn check(&self, folder: &Path) -> Result<(), Refusal> {
        check_share_path(folder, &self.written)?;
        check_share_path(folder, &self.real)?;
        let folder = folder.to_string_lossy();
        if self.moved_profiles.iter().any(|p| is_within(&p.to_string_lossy(), &folder)) {
            return Err(Refusal::UsersFolder);
        }
        Ok(())
    }
}

/// `X:\...`: a path on a drive letter, not a network or device path.
pub fn is_local_drive_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

/// The resolved folder, or the reason it must not be shared. Used to explain a refusal early;
/// the helper checks again on a held handle.
pub fn shareable_folder(path: &str, policy: &Policy) -> Result<PathBuf, String> {
    let refused = || "Only folders on this PC's own drives can be shared.".to_string();
    if !is_local_drive_path(path) {
        return Err(refused());
    }
    let link = std::fs::symlink_metadata(path).map_err(|_| "That folder cannot be opened.".to_string())?;
    if link.file_type().is_symlink() {
        return Err("This is a link to another folder. Open the real folder and share that.".into());
    }
    let real = real_path(Path::new(path)).ok_or_else(refused)?;
    if !real.is_dir() {
        return Err("Only folders can be shared.".into());
    }
    let root: String = real.to_string_lossy().chars().take(2).chain(['\\']).collect();
    if !matches!(drive_type(&root), DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK) {
        return Err(refused());
    }
    policy.check(&real).map_err(|refusal| refusal.explanation().to_string())?;
    Ok(real)
}

/// Case-insensitive "`path` is `base` or lies inside it".
pub fn is_within(path: &str, base: &str) -> bool {
    let fold = |p: &str| p.trim_end_matches('\\').to_lowercase();
    let (path, base) = (fold(path), fold(base));
    path == base || path.strip_prefix(&base).is_some_and(|rest| rest.starts_with('\\'))
}

/// Case-insensitive comparison that ignores a trailing backslash.
pub fn is_same_folder(a: &str, b: &str) -> bool {
    let fold = |p: &str| p.trim_end_matches('\\').to_lowercase();
    fold(a) == fold(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{junction, TempDir};

    #[test]
    fn folders_compare_without_case_or_trailing_slash() {
        assert!(is_same_folder(r"D:\Seeds", r"d:\seeds\"));
        assert!(!is_same_folder(r"D:\Seeds2", r"D:\Seeds"));
    }

    #[test]
    fn network_and_relative_folders_are_refused() {
        let policy = Policy::current().unwrap();
        for bad in [r"\\server\share", r"relative\x", "", r"C:"] {
            assert!(shareable_folder(bad, &policy).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn this_pcs_windows_folder_is_refused() {
        let policy = Policy::current().unwrap();
        let windows = policy.written.windows.to_string_lossy().into_owned();
        assert!(shareable_folder(&windows, &policy).is_err());
    }

    #[test]
    fn a_users_folder_that_is_a_link_is_still_protected() {
        let dir = TempDir::in_build_folder("moved-users");
        let moved = dir.folder("moved");
        std::fs::create_dir_all(moved.join("Sam").join("Documents")).unwrap();
        let elsewhere = dir.folder("profile-of-kim");
        junction(&moved.join("Kim"), &elsewhere);
        let users = dir.path().join("Users");
        junction(&users, &moved);
        let policy = Policy::new(Env {
            windows: dir.folder("win"),
            program_files: vec![dir.folder("programs")],
            program_data: dir.folder("data"),
            users_root: users,
            app_dir: dir.folder("app"),
        })
        .unwrap();
        let real = |p: &Path| real_path(p).unwrap();
        assert_eq!(policy.check(&real(&moved.join("Sam"))), Err(Refusal::UsersFolder));
        assert_eq!(policy.check(&real(&elsewhere)), Err(Refusal::UsersFolder));
        assert_eq!(policy.check(&real(&moved)), Err(Refusal::UsersFolder));
        assert!(policy.check(&real(&moved.join("Sam").join("Documents"))).is_ok());
    }

    #[test]
    fn an_unresolvable_protected_folder_fails_closed() {
        let dir = TempDir::new("missing");
        let here = dir.folder("here");
        let env = Env {
            windows: dir.path().join("not-there"),
            program_files: vec![],
            program_data: here.clone(),
            users_root: here.clone(),
            app_dir: here,
        };
        assert!(Policy::new(env).is_err());
    }
}
