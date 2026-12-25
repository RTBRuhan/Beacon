//! A folder locked in place while it is checked and changed.
//!
//! The open handle stops the folder, and the folders above it, being renamed or deleted. It does
//! not stop an empty folder being turned into a junction, so a temporary file is held inside
//! it: Windows only does that to an empty folder. The lock lasts as long as this value. A
//! program running as the same person can still swap the folder afterwards.

use windows::core::{Owned, PCWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FileAttributeTagInfo, GetFileInformationByHandleEx, GetFinalPathNameByHandleW, CREATE_NEW, DELETE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_MODE, FILE_SHARE_READ, OPEN_EXISTING,
    READ_CONTROL, WRITE_DAC,
};

use super::guest::random_bytes;
use crate::paths::{is_local_drive_path, is_same_folder};
use crate::winutil::{from_wide, wide};

/// Cloud-storage folders (OneDrive and the like) are marked this way but do not redirect.
const CLOUD_TAG: u32 = 0x9000_001A;
const CLOUD_TAG_MASK: u32 = 0xFFFF_0FFF;

pub struct HeldFolder {
    handle: Owned<HANDLE>,
    path: String,
    /// Deleted by Windows when closed.
    _pin: Owned<HANDLE>,
}

/// The true location of an open file or folder, without the `\\?\` prefix.
fn final_path(handle: HANDLE) -> Result<String, String> {
    let mut buffer = vec![0u16; 32 * 1024];
    let length = unsafe { GetFinalPathNameByHandleW(handle, &mut buffer, FILE_NAME_NORMALIZED) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err("Could not work out where this folder really is.".into());
    }
    let real = from_wide(&buffer);
    Ok(real.strip_prefix(r"\\?\").unwrap_or(&real).to_string())
}

/// Refuses anything that is not a folder, or that leads somewhere else.
fn check_is_plain_folder(handle: HANDLE) -> Result<(), String> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileAttributeTagInfo,
            (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .map_err(|e| e.message())?;
    if info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        return Err("Only folders can be shared.".into());
    }
    let redirects = info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        && info.ReparseTag & CLOUD_TAG_MASK != CLOUD_TAG;
    if redirects {
        return Err("This is a link to another folder. Open the real folder and share that.".into());
    }
    Ok(())
}

/// Creates a temporary file in `folder` that nothing else can open, move or delete.
fn create_pin(folder: &str) -> Result<Owned<HANDLE>, String> {
    let mut random = [0u8; 16];
    random_bytes(&mut random)?;
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let file = format!(r"{}\.beacon-lock-{suffix}", folder.trim_end_matches('\\'));
    let name = wide(&format!(r"\\?\{file}"));
    let pin = unsafe {
        CreateFileW(
            PCWSTR(name.as_ptr()),
            DELETE.0,
            FILE_SHARE_MODE(0),
            None,
            CREATE_NEW,
            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
            None,
        )
    }
    .map_err(|e| {
        format!(
            "Beacon locks a folder by creating a temporary file in it, and Windows did not allow that in {folder}. \
             Check that you can create files there. ({})",
            e.message()
        )
    })?;
    Ok(unsafe { Owned::new(pin) })
}

impl HeldFolder {
    /// Opens a folder on this PC's own drives with the right to change its permissions.
    pub fn open(path: &str) -> Result<HeldFolder, String> {
        let refused = || "Only folders on this PC's own drives can be shared.".to_string();
        if !is_local_drive_path(path) {
            return Err(refused());
        }
        let name = wide(path);
        let handle = unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                (READ_CONTROL | WRITE_DAC).0 | FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0,
                // No write or delete sharing: the folder cannot be moved or replaced meanwhile.
                FILE_SHARE_READ,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .map_err(|e| format!("Could not lock the folder {path}: {}", e.message()))?;
        let handle = unsafe { Owned::new(handle) };

        check_is_plain_folder(*handle)?;
        let real = final_path(*handle)?;
        if !is_local_drive_path(&real) {
            return Err(refused());
        }
        let pin = create_pin(&real)?;
        // Now that it cannot become a junction, make sure it did not already, and that the
        // temporary file really is inside it.
        check_is_plain_folder(*handle)?;
        let pinned = final_path(*pin)?;
        let inside = pinned.rsplit_once('\\').is_some_and(|(parent, _)| is_same_folder(parent, &real));
        if final_path(*handle)? != real || !inside {
            return Err("The folder changed while Beacon was locking it. Nothing was done.".into());
        }
        Ok(HeldFolder { handle, path: real, _pin: pin })
    }

    /// The folder's true location, read from the handle.
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn handle(&self) -> HANDLE {
        *self.handle
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{junction, TempDir};
    use windows::Win32::Foundation::ERROR_DIR_NOT_EMPTY;
    use windows::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES};
    use windows::Win32::System::IO::DeviceIoControl;

    fn text(path: &std::path::Path) -> String {
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn a_held_folder_and_its_parent_cannot_be_swapped() {
        let dir = TempDir::new("held");
        let parent = dir.folder("parent");
        let folder = parent.join("shared");
        std::fs::create_dir(&folder).unwrap();
        let held = HeldFolder::open(&text(&folder)).unwrap();
        assert!(held.path().to_lowercase().ends_with(r"parent\shared"));
        assert!(std::fs::rename(&folder, parent.join("moved")).is_err());
        assert!(std::fs::remove_dir(&folder).is_err());
        assert!(std::fs::rename(&parent, dir.path().join("moved")).is_err());
        drop(held);
        std::fs::rename(&folder, parent.join("moved")).unwrap();
    }

    /// What a program with ordinary rights does to turn a folder into a junction.
    fn redirect(folder: &std::path::Path, target: &std::path::Path) -> windows::core::Result<()> {
        const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
        const MOUNT_POINT: u32 = 0xA000_0003;
        let name = wide(&text(folder));
        let handle = unsafe {
            Owned::new(CreateFileW(
                PCWSTR(name.as_ptr()),
                FILE_WRITE_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )?)
        };
        let substitute: Vec<u16> = format!(r"\??\{}", text(target)).encode_utf16().collect();
        let length = (substitute.len() * 2) as u16;
        let mut data = Vec::new();
        data.extend(MOUNT_POINT.to_le_bytes());
        // Data length, reserved, then offset and length of both names, each name ending in a zero.
        for field in [length + 12, 0, 0, length, length + 2, 0] {
            data.extend(field.to_le_bytes());
        }
        data.extend(substitute.iter().chain(&[0, 0]).flat_map(|c| c.to_le_bytes()));
        unsafe {
            DeviceIoControl(
                *handle,
                FSCTL_SET_REPARSE_POINT,
                Some(data.as_ptr().cast()),
                data.len() as u32,
                None,
                0,
                None,
                None,
            )
        }
    }

    #[test]
    fn an_empty_held_folder_cannot_be_turned_into_a_junction() {
        let dir = TempDir::new("redirect");
        let folder = dir.folder("empty");
        let target = dir.folder("target");
        let held = HeldFolder::open(&text(&folder)).unwrap();
        let error = redirect(&folder, &target).unwrap_err();
        assert_eq!(error.code(), ERROR_DIR_NOT_EMPTY.to_hresult());
        let pin = std::fs::read_dir(&folder).unwrap().next().unwrap().unwrap().path();
        assert!(std::fs::remove_file(&pin).is_err() && std::fs::rename(&pin, dir.path().join("out")).is_err());
        drop(held);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0, "the temporary file is gone");
        // The same request works once nothing holds the folder, so the refusal above is real.
        redirect(&folder, &target).unwrap();
        assert!(HeldFolder::open(&text(&folder)).is_err());
        std::fs::remove_dir(&folder).unwrap();
    }

    #[test]
    fn links_are_refused_and_links_above_are_resolved() {
        let dir = TempDir::new("links");
        let real = dir.folder("real");
        std::fs::create_dir(real.join("inner")).unwrap();
        let link = dir.path().join("link");
        junction(&link, &real);
        assert!(HeldFolder::open(&text(&link)).is_err());
        let through = HeldFolder::open(&text(&link.join("inner"))).unwrap();
        assert!(through.path().to_lowercase().ends_with(r"real\inner"));
    }

    #[test]
    fn network_and_relative_paths_are_refused() {
        for bad in [r"\\server\share", r"\\?\C:\x", "x", ""] {
            assert!(HeldFolder::open(bad).is_err(), "{bad}");
        }
    }
}
