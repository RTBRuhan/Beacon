//! Reading shares and their permissions. Nothing here changes anything.

use windows::core::PCWSTR;
use windows::Win32::NetworkManagement::NetManagement::{NetApiBufferFree, MAX_PREFERRED_LENGTH};
use windows::Win32::Security::{
    GetAce, GetSecurityDescriptorDacl, ACCESS_ALLOWED_ACE, ACL, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::Storage::FileSystem::{NetShareEnum, SHARE_INFO_1};
use windows::Win32::System::Registry::{
    RegGetValueW, HKEY_LOCAL_MACHINE, REG_ROUTINE_FLAGS, RRF_RT_REG_BINARY, RRF_RT_REG_MULTI_SZ,
};

use crate::policy::{Access, Ace};
use crate::winutil::{sid_to_string, text_at, wide, win32_message};

/// The description Beacon puts on the shares it creates.
pub const MARKER: &str = "Shared with Beacon";

const SHARES_KEY: &str = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Shares";
const STYPE_SPECIAL: u32 = 0x8000_0000;
const STYPE_KIND_MASK: u32 = 0x0FFF_FFFF;
const ERROR_MORE_DATA: u32 = 234;

#[derive(Debug, Clone)]
pub struct LocalShare {
    pub name: String,
    pub path: String,
    pub remark: String,
    pub aces: Vec<Ace>,
}

impl LocalShare {
    pub fn by_beacon(&self) -> bool {
        self.remark == MARKER
    }

    pub fn grants(&self, sid: &str) -> bool {
        self.aces.iter().any(|a| a.allow && a.sid == sid)
    }
}

pub struct ShareEntry {
    pub name: String,
    pub remark: String,
    kind: u32,
}

impl ShareEntry {
    /// An ordinary folder share, not an administrative or hidden one.
    pub fn is_user_folder(&self) -> bool {
        self.kind & STYPE_SPECIAL == 0 && self.kind & STYPE_KIND_MASK == 0 && !self.name.ends_with('$')
    }
}

/// Lists the shares of a computer (`None` = this PC). The error is the Win32 status.
pub fn enumerate(server: Option<&str>) -> Result<Vec<ShareEntry>, u32> {
    let server_wide = server.map(|s| wide(&format!(r"\\{s}")));
    let server_ptr = server_wide.as_ref().map_or(PCWSTR::null(), |s| PCWSTR(s.as_ptr()));
    let mut found = Vec::new();
    let mut resume = 0u32;
    loop {
        let mut buffer: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        let status = unsafe {
            NetShareEnum(server_ptr, 1, &mut buffer, MAX_PREFERRED_LENGTH, &mut read, &mut total, Some(&mut resume))
        };
        if status == 0 || status == ERROR_MORE_DATA {
            let entries = unsafe { std::slice::from_raw_parts(buffer.cast::<SHARE_INFO_1>(), read as usize) };
            found.extend(entries.iter().map(|e| unsafe {
                ShareEntry { name: text_at(e.shi1_netname), remark: text_at(e.shi1_remark), kind: e.shi1_type.0 }
            }));
        }
        if !buffer.is_null() {
            unsafe { NetApiBufferFree(Some(buffer.cast())) };
        }
        match status {
            0 => return Ok(found),
            ERROR_MORE_DATA => continue,
            other => return Err(other),
        }
    }
}

fn registry_value(subkey: &str, name: &str, flags: REG_ROUTINE_FLAGS) -> Option<Vec<u8>> {
    let (subkey, name) = (wide(subkey), wide(name));
    let mut size = 0u32;
    let query = |data: Option<*mut core::ffi::c_void>, size: &mut u32| unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, PCWSTR(subkey.as_ptr()), PCWSTR(name.as_ptr()), flags, None, data, Some(size))
    };
    if query(None, &mut size).0 != 0 {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    if query(Some(data.as_mut_ptr().cast()), &mut size).0 != 0 {
        return None;
    }
    data.truncate(size as usize);
    Some(data)
}

fn share_folder(name: &str) -> Option<String> {
    let bytes = registry_value(SHARES_KEY, name, RRF_RT_REG_MULTI_SZ)?;
    let text: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    String::from_utf16_lossy(&text)
        .split('\0')
        .find_map(|line| line.strip_prefix("Path=").map(str::to_string))
}

/// Maps a permission mask to the three levels Windows shows for shares.
pub fn access_from_mask(mask: u32) -> Access {
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const CHANGE_OWNERSHIP: u32 = 0x000C_0000; // WRITE_DAC | WRITE_OWNER
    const WRITING: u32 = 0x0001_0156; // write data/append/attributes, delete child, DELETE
    if mask & (GENERIC_ALL | CHANGE_OWNERSHIP) != 0 {
        Access::Full
    } else if mask & (GENERIC_WRITE | WRITING) != 0 {
        Access::Change
    } else {
        Access::Read
    }
}

/// The allow and deny entries of a security descriptor. A missing list means everyone has full access.
pub fn aces_of(descriptor: PSECURITY_DESCRIPTOR) -> Result<Vec<Ace>, String> {
    const ALLOW: u8 = 0;
    const DENY: u8 = 1;
    let everyone_full = || vec![Ace { sid: "S-1-1-0".into(), access: Access::Full, allow: true }];
    let (mut present, mut defaulted) = Default::default();
    let mut acl: *mut ACL = std::ptr::null_mut();
    unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted) }
        .map_err(|e| e.message())?;
    if !present.as_bool() || acl.is_null() {
        return Ok(everyone_full());
    }
    let count = unsafe { (*acl).AceCount };
    let mut aces = Vec::new();
    for index in 0..u32::from(count) {
        let mut raw: *mut core::ffi::c_void = std::ptr::null_mut();
        unsafe { GetAce(acl, index, &mut raw) }.map_err(|e| e.message())?;
        let entry = raw.cast::<ACCESS_ALLOWED_ACE>();
        let kind = unsafe { (*entry).Header.AceType };
        if kind != ALLOW && kind != DENY {
            continue;
        }
        let sid = unsafe { PSID(std::ptr::addr_of!((*entry).SidStart).cast_mut().cast()) };
        aces.push(Ace {
            sid: sid_to_string(sid)?,
            access: access_from_mask(unsafe { (*entry).Mask }),
            allow: kind == ALLOW,
        });
    }
    Ok(aces)
}

fn stored_permissions(name: &str) -> Result<Vec<Ace>, String> {
    match registry_value(&format!(r"{SHARES_KEY}\Security"), name, RRF_RT_REG_BINARY) {
        // u32 storage keeps the descriptor aligned.
        Some(bytes) => {
            let mut aligned = vec![0u32; bytes.len().div_ceil(4)];
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), aligned.as_mut_ptr().cast::<u8>(), bytes.len());
            }
            aces_of(PSECURITY_DESCRIPTOR(aligned.as_mut_ptr().cast()))
        }
        // Windows' default for a share without stored permissions.
        None => Ok(vec![Ace { sid: "S-1-1-0".into(), access: Access::Read, allow: true }]),
    }
}

/// Every non-administrative folder share on this PC, whoever made it.
pub fn local_shares() -> Result<Vec<LocalShare>, String> {
    let entries = enumerate(None).map_err(|code| format!("Could not read this PC's shares: {}", win32_message(code)))?;
    entries
        .into_iter()
        .filter(ShareEntry::is_user_folder)
        .map(|entry| {
            Ok(LocalShare {
                path: share_folder(&entry.name).unwrap_or_default(),
                aces: stored_permissions(&entry.name)?,
                name: entry.name,
                remark: entry.remark,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_map_to_share_levels() {
        assert_eq!(access_from_mask(0x0012_00A9), Access::Read);
        assert_eq!(access_from_mask(0x0013_01BF), Access::Change);
        assert_eq!(access_from_mask(0x001F_01FF), Access::Full);
        assert_eq!(access_from_mask(0x1000_0000), Access::Full);
        assert_eq!(access_from_mask(0x8000_0000), Access::Read);
    }
}
