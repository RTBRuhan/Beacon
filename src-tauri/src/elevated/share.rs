//! Creating, changing and removing shares. Needs administrator rights.

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    SDDL_REVISION_1,
};
use windows::Win32::Security::{
    AddAccessAllowedAce, DeleteAce, GetAce, GetSecurityDescriptorDacl, InitializeAcl, InitializeSecurityDescriptor,
    SetSecurityDescriptorDacl, ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_DESCRIPTOR,
};
use windows::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
use windows::Win32::Storage::FileSystem::{
    NetShareAdd, NetShareDel, NetShareGetInfo, NetShareSetInfo, SHARE_INFO_1501, SHARE_INFO_502, STYPE_DISKTREE,
};

use crate::policy::{is_broad_sid, Access, Ace};
use crate::protocol::Level;
use crate::shares::{aces_of, LocalShare, MARKER};
use crate::winutil::{parse_sid, sid_to_string, text_at, wide, win32_message, LocalMem};

/// What the share levels mean: "View only" is Read, "Can edit" is Change. Full is never given.
pub fn access_mask(access: Access) -> u32 {
    match access {
        Access::Read => 0x0012_00A9,
        Access::Change => 0x0013_01BF,
        Access::Full => 0x001F_01FF,
    }
}

fn is_account_sid(sid: &str) -> bool {
    sid.strip_prefix("S-1-")
        .is_some_and(|rest| !rest.is_empty() && rest.split('-').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())))
}

fn entry(kind: char, access: Access, sid: &str) -> Result<String, String> {
    if !is_account_sid(sid) || (kind == 'A' && is_broad_sid(sid)) {
        return Err("Beacon will not give that account access.".into());
    }
    Ok(format!("({kind};;{:#x};;;{sid})", access_mask(access)))
}

/// Permissions for a new Beacon share: the signed-in user, plus the Beacon guest if chosen.
pub fn new_share_sddl(owner: &str, guest: Option<&str>, level: Level) -> Result<String, String> {
    let access = match level {
        Level::View => Access::Read,
        Level::Edit => Access::Change,
    };
    let mut sddl = format!("D:{}", entry('A', access, owner)?);
    if let Some(guest) = guest {
        sddl += &entry('A', access, guest)?;
    }
    Ok(sddl)
}

const ALLOW: u8 = 0;
const DENY: u8 = 1;
const FILE_READ_DATA: u32 = 0x1;

/// What is left of a permission once writing is taken away. Never adds anything.
fn read_part(mask: u32) -> u32 {
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_EXECUTE: u32 = 0x2000_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    let mut expanded = mask;
    if mask & GENERIC_ALL != 0 {
        expanded |= access_mask(Access::Full);
    }
    if mask & GENERIC_READ != 0 {
        expanded |= 0x0012_0089;
    }
    if mask & GENERIC_EXECUTE != 0 {
        expanded |= 0x0012_00A0;
    }
    expanded & access_mask(Access::Read)
}

/// An editable copy of a share's permission list. Entries that are not touched stay exactly
/// as they were, bit for bit.
pub struct Acl(Vec<u32>);

struct Entry {
    kind: u8,
    sid: String,
    mask: u32,
    raw: *mut ACCESS_ALLOWED_ACE,
}

impl Acl {
    /// Room for the one entry Beacon may add.
    const SPARE: usize = 128;

    fn pointer(&mut self) -> *mut ACL {
        self.0.as_mut_ptr().cast()
    }

    fn empty() -> Result<Acl, String> {
        let mut acl = Acl(vec![0u32; Self::SPARE / 4]);
        unsafe { InitializeAcl(acl.pointer(), Self::SPARE as u32, ACL_REVISION) }.map_err(|e| e.message())?;
        Ok(acl)
    }

    /// `None` when the descriptor has no permission list, which lets everyone in.
    pub fn copy_of(descriptor: PSECURITY_DESCRIPTOR) -> Result<Option<Acl>, String> {
        let (mut present, mut defaulted) = Default::default();
        let mut source: *mut ACL = std::ptr::null_mut();
        unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut source, &mut defaulted) }
            .map_err(|e| e.message())?;
        if !present.as_bool() || source.is_null() {
            return Ok(None);
        }
        let size = usize::from(unsafe { (*source).AclSize });
        let mut acl = Acl(vec![0u32; (size + Self::SPARE).div_ceil(4)]);
        unsafe {
            std::ptr::copy_nonoverlapping(source.cast::<u8>(), acl.0.as_mut_ptr().cast::<u8>(), size);
            (*acl.pointer()).AclSize = (acl.0.len() * 4) as u16;
        }
        Ok(Some(acl))
    }

    fn entry(&mut self, index: u32) -> Result<Entry, String> {
        let mut raw: *mut core::ffi::c_void = std::ptr::null_mut();
        unsafe { GetAce(self.pointer(), index, &mut raw) }.map_err(|e| e.message())?;
        let raw = raw.cast::<ACCESS_ALLOWED_ACE>();
        let kind = unsafe { (*raw).Header.AceType };
        // Other kinds could grant access in ways Beacon does not understand.
        if kind != ALLOW && kind != DENY {
            return Err("This share has advanced permissions, so Beacon leaves it unchanged.".into());
        }
        let sid = unsafe { PSID(std::ptr::addr_of!((*raw).SidStart).cast_mut().cast()) };
        Ok(Entry { kind, sid: sid_to_string(sid)?, mask: unsafe { (*raw).Mask }, raw })
    }

    fn length(&mut self) -> u32 {
        u32::from(unsafe { (*self.pointer()).AceCount })
    }

    fn delete(&mut self, index: u32) -> Result<(), String> {
        unsafe { DeleteAce(self.pointer(), index) }.map_err(|e| e.message())
    }

    /// Removes every entry of one account and nothing else.
    pub fn remove_account(&mut self, sid: &str) -> Result<(), String> {
        for index in (0..self.length()).rev() {
            if self.entry(index)?.sid == sid {
                self.delete(index)?;
            }
        }
        Ok(())
    }

    /// Open-to-anyone grants are dropped, named accounts lose everything but reading, blocks
    /// stay as they are, and the signed-in user can view.
    pub fn view_only(current: Option<Acl>, owner: &str) -> Result<Acl, String> {
        if !is_account_sid(owner) || is_broad_sid(owner) {
            return Err("Beacon will not give that account access.".into());
        }
        let mut acl = match current {
            Some(acl) => acl,
            None => Acl::empty()?,
        };
        let mut owner_can_view = false;
        for index in (0..acl.length()).rev() {
            let entry = acl.entry(index)?;
            if entry.kind != ALLOW {
                continue;
            }
            let kept = read_part(entry.mask);
            if is_broad_sid(&entry.sid) || kept & FILE_READ_DATA == 0 {
                acl.delete(index)?;
            } else {
                unsafe { (*entry.raw).Mask = kept };
                owner_can_view |= entry.sid == owner;
            }
        }
        if !owner_can_view {
            let sid = parse_sid(owner)?;
            unsafe { AddAccessAllowedAce(acl.pointer(), ACL_REVISION, access_mask(Access::Read), sid.psid) }
                .map_err(|e| e.message())?;
        }
        Ok(acl)
    }
}

struct Descriptor {
    pointer: PSECURITY_DESCRIPTOR,
    _memory: LocalMem,
}

fn descriptor(sddl: &str) -> Result<Descriptor, String> {
    let text = wide(sddl);
    let mut pointer = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(text.as_ptr()), SDDL_REVISION_1, &mut pointer, None)
    }
    .map_err(|e| format!("Could not build the permissions: {}", e.message()))?;
    Ok(Descriptor { pointer, _memory: LocalMem(pointer.0) })
}

fn check(status: u32, what: &str) -> Result<(), String> {
    if status == 0 {
        Ok(())
    } else {
        Err(format!("{what}: {}", win32_message(status)))
    }
}

pub fn create(name: &str, path: &str, sddl: &str) -> Result<(), String> {
    let permissions = descriptor(sddl)?;
    let (mut name, mut path, mut remark) = (wide(name), wide(path), wide(MARKER));
    let info = SHARE_INFO_502 {
        shi502_netname: PWSTR(name.as_mut_ptr()),
        shi502_type: STYPE_DISKTREE,
        shi502_remark: PWSTR(remark.as_mut_ptr()),
        shi502_max_uses: u32::MAX,
        shi502_path: PWSTR(path.as_mut_ptr()),
        shi502_security_descriptor: permissions.pointer,
        ..Default::default()
    };
    let status = unsafe { NetShareAdd(PCWSTR::null(), 502, (&info as *const SHARE_INFO_502).cast(), None) };
    check(status, "Windows could not share the folder")
}

pub struct Existing {
    pub share: LocalShare,
    /// The permissions as they were, kept in the ledger.
    pub sddl: String,
    pub acl: Option<Acl>,
}

fn sddl_of(pointer: PSECURITY_DESCRIPTOR) -> Result<String, String> {
    let mut text = PWSTR::null();
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            pointer,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        )
    }
    .map_err(|e| e.message())?;
    let _memory = LocalMem(text.0.cast());
    Ok(unsafe { text_at(text) })
}

/// Reads an ordinary folder share. Administrative and hidden shares are refused.
pub fn get(name: &str) -> Result<Existing, String> {
    let wide_name = wide(name);
    let mut buffer: *mut u8 = std::ptr::null_mut();
    let status = unsafe { NetShareGetInfo(PCWSTR::null(), PCWSTR(wide_name.as_ptr()), 502, &mut buffer) };
    check(status, "That share was not found")?;
    let read = || -> Result<Existing, String> {
        let info = unsafe { &*buffer.cast::<SHARE_INFO_502>() };
        let actual_name = unsafe { text_at(info.shi502_netname) };
        if info.shi502_type != STYPE_DISKTREE || actual_name.ends_with('$') {
            return Err("Beacon does not change Windows' own shares.".into());
        }
        let permissions = info.shi502_security_descriptor;
        let acl = if permissions.0.is_null() { None } else { Acl::copy_of(permissions)? };
        let (aces, sddl) = if permissions.0.is_null() {
            (vec![Ace { sid: "S-1-1-0".into(), access: Access::Read, allow: true }], "D:(A;;0x1200a9;;;WD)".into())
        } else {
            (aces_of(permissions)?, sddl_of(permissions)?)
        };
        let share = unsafe {
            LocalShare {
                name: actual_name,
                path: text_at(info.shi502_path),
                remark: text_at(info.shi502_remark),
                aces,
            }
        };
        Ok(Existing { share, sddl, acl })
    };
    let result = read();
    unsafe { NetApiBufferFree(Some(buffer.cast())) };
    result
}

pub fn set_permissions(name: &str, acl: &mut Acl) -> Result<(), String> {
    let mut built = SECURITY_DESCRIPTOR::default();
    let pointer = PSECURITY_DESCRIPTOR((&mut built as *mut SECURITY_DESCRIPTOR).cast());
    unsafe {
        InitializeSecurityDescriptor(pointer, SECURITY_DESCRIPTOR_REVISION).map_err(|e| e.message())?;
        SetSecurityDescriptorDacl(pointer, true, Some(acl.pointer()), false).map_err(|e| e.message())?;
    }
    let name = wide(name);
    let info = SHARE_INFO_1501 { shi1501_security_descriptor: pointer, ..Default::default() };
    let status = unsafe {
        NetShareSetInfo(PCWSTR::null(), PCWSTR(name.as_ptr()), 1501, (&info as *const SHARE_INFO_1501).cast(), None)
    };
    check(status, "Windows could not change the permissions")
}

pub fn delete(name: &str) -> Result<(), String> {
    let name = wide(name);
    let status = unsafe { NetShareDel(PCWSTR::null(), PCWSTR(name.as_ptr()), None) };
    check(status, "Windows could not stop sharing")
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "S-1-5-21-1-2-3-1001";
    const GUEST: &str = "S-1-5-21-1-2-3-1050";

    #[test]
    fn view_only_is_read_and_edit_is_change_never_full() {
        let view = new_share_sddl(OWNER, None, Level::View).unwrap();
        assert_eq!(view, format!("D:(A;;0x1200a9;;;{OWNER})"));
        let edit = new_share_sddl(OWNER, Some(GUEST), Level::Edit).unwrap();
        assert_eq!(edit, format!("D:(A;;0x1301bf;;;{OWNER})(A;;0x1301bf;;;{GUEST})"));
    }

    #[test]
    fn open_accounts_are_never_granted() {
        for sid in ["S-1-1-0", "S-1-5-7", "S-1-5-32-546", "S-1-5-21-1-2-3-501", "WD", "S-1-1-0)(A;;GA;;;WD", ""] {
            assert!(new_share_sddl(sid, None, Level::View).is_err(), "{sid}");
            assert!(new_share_sddl(OWNER, Some(sid), Level::View).is_err(), "{sid}");
        }
    }

    /// Edits a permission list in memory and returns it as text.
    fn edited(before: &str, edit: impl FnOnce(Option<Acl>) -> Acl) -> String {
        let built = descriptor(before).unwrap();
        let mut acl = edit(Acl::copy_of(built.pointer).unwrap());
        let mut after = SECURITY_DESCRIPTOR::default();
        let pointer = PSECURITY_DESCRIPTOR((&mut after as *mut SECURITY_DESCRIPTOR).cast());
        unsafe {
            InitializeSecurityDescriptor(pointer, SECURITY_DESCRIPTOR_REVISION).unwrap();
            SetSecurityDescriptorDacl(pointer, true, Some(acl.pointer()), false).unwrap();
        }
        sddl_of(pointer).unwrap()
    }

    /// The same list as Windows writes it, so comparisons ignore spelling.
    fn normal(sddl: &str) -> String {
        sddl_of(descriptor(sddl).unwrap().pointer).unwrap()
    }

    #[test]
    fn removing_an_account_leaves_every_other_entry_exactly() {
        // A "deny write" block and a write-only grant must come through unchanged.
        let others = "(D;;0x100116;;;S-1-5-21-1-2-3-1002)(A;;0x100116;;;S-1-5-32-544)(A;;FA;;;WD)";
        let before = format!("D:(A;;0x1301bf;;;{GUEST}){others}(D;;0x2;;;{GUEST})");
        let after = edited(&before, |acl| {
            let mut acl = acl.unwrap();
            acl.remove_account(GUEST).unwrap();
            acl
        });
        assert_eq!(after, normal(&format!("D:{others}")));
    }

    #[test]
    fn making_view_only_keeps_blocks_and_never_adds_access() {
        let block = "(D;;0x100116;;;S-1-5-21-1-2-3-1002)";
        let write_only = "(A;;0x100116;;;S-1-5-21-1-2-3-1003)";
        let before = format!("D:{block}(A;;FA;;;WD)(A;;FA;;;BU)(A;;FA;;;BA)(A;;0x1301bf;;;{GUEST}){write_only}");
        let after = edited(&before, |acl| Acl::view_only(acl, OWNER).unwrap());
        assert_eq!(
            after,
            normal(&format!("D:{block}(A;;0x1200a9;;;BA)(A;;0x1200a9;;;{GUEST})(A;;0x1200a9;;;{OWNER})"))
        );
    }

    #[test]
    fn a_share_with_no_permission_list_becomes_owner_view_only() {
        let after = edited("D:", |_| Acl::view_only(None, OWNER).unwrap());
        assert_eq!(after, normal(&format!("D:(A;;0x1200a9;;;{OWNER})")));
        assert!(Acl::view_only(None, "S-1-1-0").is_err());
    }

    #[test]
    fn windows_accepts_the_permission_text() {
        // Only builds the structure in memory; nothing on the PC changes.
        let sddl = new_share_sddl(OWNER, Some(GUEST), Level::Edit).unwrap();
        let built = descriptor(&sddl).unwrap();
        let aces = aces_of(built.pointer).unwrap();
        assert_eq!(aces.len(), 2);
        assert!(aces.iter().all(|a| a.access == Access::Change && a.allow));
    }
}
