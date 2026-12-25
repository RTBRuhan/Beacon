//! The Beacon guest's permission on a shared folder, changed through the held handle.
//! Only the guest's own entry is ever added or removed.

use windows::core::PWSTR;
use windows::Win32::Security::Authorization::{
    GetSecurityInfo, SetEntriesInAclW, SetSecurityInfo, EXPLICIT_ACCESS_W, REVOKE_ACCESS, SET_ACCESS, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows::Win32::Security::{
    EqualSid, GetAce, GetSecurityDescriptorControl, ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION,
    INHERITED_ACE, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, UNPROTECTED_DACL_SECURITY_INFORMATION,
};

use super::held::HeldFolder;
use crate::paths::is_same_folder;
use crate::protocol::Level;
use crate::shares::LocalShare;
use crate::winutil::{parse_sid, win32_message, LocalMem};

/// Read and run, or modify. Never full control.
pub fn folder_mask(level: Level) -> u32 {
    match level {
        Level::View => 0x0012_00A9,
        Level::Edit => 0x0013_01BF,
    }
}

pub fn highest(a: Option<Level>, b: Option<Level>) -> Option<Level> {
    a.into_iter().chain(b).max_by_key(|level| folder_mask(*level))
}

/// The level the guest still needs on `folder`, judged from the shares that exist.
pub fn needed_level(folder: &str, shares: &[LocalShare], guest: &str) -> Option<Level> {
    shares
        .iter()
        // Every guest share gets its own entry, so only shares of this very folder need this one.
        .filter(|s| is_same_folder(&s.path, folder))
        .flat_map(|s| s.aces.iter().filter(|a| a.allow && a.sid == guest))
        .map(|a| Some(if a.access == crate::policy::Access::Read { Level::View } else { Level::Edit }))
        .fold(None, highest)
}

struct FolderAcl {
    acl: *mut ACL,
    protected: bool,
    _memory: LocalMem,
}

fn read_acl(folder: &HeldFolder) -> Result<FolderAcl, String> {
    let mut acl: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let status = unsafe {
        GetSecurityInfo(
            folder.handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&mut acl),
            None,
            Some(&mut descriptor),
        )
    };
    if status.0 != 0 {
        return Err(format!("Could not read the folder's permissions: {}", win32_message(status.0)));
    }
    let memory = LocalMem(descriptor.0);
    let (mut control, mut revision) = (0u16, 0u32);
    unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) }.map_err(|e| e.message())?;
    Ok(FolderAcl { acl, protected: control & SE_DACL_PROTECTED.0 != 0, _memory: memory })
}

/// The mask of the guest's own (not inherited) allow entry, if it has one.
fn own_entry(acl: *const ACL, guest: PSID) -> Result<Option<u32>, String> {
    const ALLOW: u8 = 0;
    let mut mask = None;
    for index in 0..u32::from(unsafe { (*acl).AceCount }) {
        let mut raw: *mut core::ffi::c_void = std::ptr::null_mut();
        unsafe { GetAce(acl, index, &mut raw) }.map_err(|e| e.message())?;
        let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
        let header = unsafe { (*ace).Header };
        if header.AceType != ALLOW || u32::from(header.AceFlags) & INHERITED_ACE.0 != 0 {
            continue;
        }
        let sid = unsafe { PSID(std::ptr::addr_of!((*ace).SidStart).cast_mut().cast()) };
        if unsafe { EqualSid(sid, guest) }.is_ok() {
            mask = Some(mask.unwrap_or(0) | unsafe { (*ace).Mask });
        }
    }
    Ok(mask)
}

/// Replaces the guest's entry with `mask`, or removes it. Windows passes the result down to
/// everything inside, so writing an unchanged list again also repairs a write that stopped
/// part way.
fn write_acl(folder: &HeldFolder, current: &FolderAcl, guest: PSID, mask: Option<u32>) -> Result<(), String> {
    let change = EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask.unwrap_or(0),
        grfAccessMode: if mask.is_some() { SET_ACCESS } else { REVOKE_ACCESS },
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: PWSTR(guest.0.cast()),
            ..Default::default()
        },
    };
    let mut updated: *mut ACL = std::ptr::null_mut();
    let status = unsafe { SetEntriesInAclW(Some(&[change]), Some(current.acl), &mut updated) };
    if status.0 != 0 {
        return Err(format!("Could not prepare the folder's permissions: {}", win32_message(status.0)));
    }
    let _memory = LocalMem(updated.cast());
    apply_acl(folder, current, updated)
}

/// Writes `acl` to the folder, keeping whether it takes entries from its parent.
fn apply_acl(folder: &HeldFolder, current: &FolderAcl, acl: *const ACL) -> Result<(), String> {
    let keep_inheritance = if current.protected {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    let status = unsafe {
        SetSecurityInfo(
            folder.handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | keep_inheritance,
            None,
            None,
            Some(acl),
            None,
        )
    };
    if status.0 != 0 {
        return Err(format!("Could not set the folder's permissions: {}", win32_message(status.0)));
    }
    Ok(())
}

/// The entry to leave behind: what the guest `has` if that is within what is `needed`,
/// otherwise what is needed. Never adds or raises an entry that is enough already.
fn reduced(has: Option<u32>, needed: Option<Level>) -> Option<u32> {
    let has = has?;
    let needed = folder_mask(needed?);
    Some(if has & !needed == 0 { has } else { needed })
}

/// Sets the guest's entry to exactly `level`, raising or lowering it.
pub fn set(folder: &HeldFolder, guest_sid: &str, level: Level) -> Result<(), String> {
    let guest = parse_sid(guest_sid)?;
    let current = read_acl(folder)?;
    // No permission list at all means everyone already has access; adding one would lock others out.
    if current.acl.is_null() {
        return Ok(());
    }
    write_acl(folder, &current, guest.psid, Some(folder_mask(level)))
}

/// Lowers or removes the guest's entry to what is still `needed`. Never adds one.
/// Returns true when no entry of the guest's own is left.
pub fn reduce(folder: &HeldFolder, guest_sid: &str, needed: Option<Level>) -> Result<bool, String> {
    let guest = parse_sid(guest_sid)?;
    let current = read_acl(folder)?;
    if current.acl.is_null() {
        return Ok(true);
    }
    // Written even when the top folder looks right: an earlier write may not have reached inside.
    let has = own_entry(current.acl, guest.psid)?;
    let keep = reduced(has, needed);
    if keep == has {
        // Nothing to change: the list goes back as it is, so hand-made entries survive.
        apply_acl(folder, &current, current.acl)?;
    } else {
        write_acl(folder, &current, guest.psid, keep)?;
    }
    Ok(keep.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Access, Ace};
    use crate::testing::TempDir;

    fn share(path: &str, sid: &str, access: Access) -> LocalShare {
        LocalShare {
            name: "n".into(),
            path: path.into(),
            remark: String::new(),
            aces: vec![Ace { sid: sid.into(), access, allow: true }],
        }
    }

    #[test]
    fn access_is_kept_only_while_a_share_needs_it() {
        let guest = "S-1-5-21-1-2-3-1050";
        let shares = [share(r"D:\a\", guest, Access::Change), share(r"D:\B", guest, Access::Read)];
        assert_eq!(needed_level(r"D:\A", &shares, guest), Some(Level::Edit));
        assert_eq!(needed_level(r"D:\B", &shares, guest), Some(Level::View));
        assert_eq!(needed_level(r"D:\C", &shares, guest), None);
        assert_eq!(needed_level(r"D:\", &shares, guest), None, "a parent does not inherit a child's need");
        assert_eq!(needed_level(r"D:\B", &shares, "S-1-5-21-9"), None);
        assert_eq!(highest(Some(Level::View), Some(Level::Edit)), Some(Level::Edit));
        assert_eq!(highest(None, Some(Level::View)), Some(Level::View));
    }

    #[test]
    fn an_entry_is_only_ever_lowered_or_removed() {
        let (view, edit) = (folder_mask(Level::View), folder_mask(Level::Edit));
        assert_eq!(reduced(None, Some(Level::Edit)), None, "never adds");
        assert_eq!(reduced(Some(view), Some(Level::Edit)), Some(view), "never raises");
        assert_eq!(reduced(Some(edit), Some(Level::View)), Some(view));
        assert_eq!(reduced(Some(edit), Some(Level::Edit)), Some(edit));
        assert_eq!(reduced(Some(edit), None), None);
    }

    // Works on a temporary folder owned by the test, using a made-up account id. Manual because
    // AGENTS.md forbids routine tests from changing folder permissions: `cargo test -- --ignored`.
    #[test]
    #[ignore = "changes permissions on a temporary folder; run by hand"]
    fn changes_only_the_guests_entry_and_children_inherit_it() {
        let dir = TempDir::new("acl");
        let path = dir.folder("shared");
        std::fs::write(path.join("child.txt"), "x").unwrap();
        let folder = HeldFolder::open(&path.to_string_lossy()).unwrap();
        let guest = "S-1-5-21-1111111111-222222222-333333333-4444";
        let parsed = parse_sid(guest).unwrap();
        let entry = || own_entry(read_acl(&folder).unwrap().acl, parsed.psid).unwrap();
        let count = |f: &HeldFolder| unsafe { (*read_acl(f).unwrap().acl).AceCount };
        let before = count(&folder);

        set(&folder, guest, Level::Edit).unwrap();
        assert_eq!(entry(), Some(folder_mask(Level::Edit)));
        let child = std::process::Command::new("icacls").arg(path.join("child.txt")).output().unwrap();
        assert!(String::from_utf8_lossy(&child.stdout).contains(guest), "children inherit");
        assert!(!reduce(&folder, guest, Some(Level::View)).unwrap());
        assert_eq!(entry(), Some(folder_mask(Level::View)));
        assert!(!reduce(&folder, guest, Some(Level::Edit)).unwrap(), "never raises");
        assert!(reduce(&folder, guest, None).unwrap());
        assert_eq!(count(&folder), before);
    }
}
