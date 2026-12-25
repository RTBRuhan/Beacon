//! Small helpers shared by the Windows-facing modules.

use windows::core::{Owned, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows::Win32::Security::{
    GetTokenInformation, LookupAccountNameW, LookupAccountSidW, TokenUser, PSID, SID_NAME_USE,
    TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// # Safety
/// `text` must be null or point to a null-terminated UTF-16 string.
pub unsafe fn text_at(text: PWSTR) -> String {
    if text.is_null() {
        String::new()
    } else {
        String::from_utf16_lossy(text.as_wide())
    }
}

pub fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

/// Turns a Win32 status code into a readable message.
pub fn win32_message(code: u32) -> String {
    let message = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(code)).message();
    format!("{} (code {code})", message.trim())
}

/// Makes COM usable on the current thread. Safe to call repeatedly.
pub fn init_com() {
    // An "already initialised" result is fine; the thread keeps COM either way.
    let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
}

/// Memory returned by Windows that must be released with `LocalFree`.
pub struct LocalMem(pub *mut core::ffi::c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(Some(HLOCAL(self.0))) };
        }
    }
}

pub fn sid_to_string(sid: PSID) -> Result<String, String> {
    unsafe {
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut text).map_err(|e| e.message())?;
        let _memory = LocalMem(text.0.cast());
        Ok(text_at(text))
    }
}

/// A SID parsed from text, owned together with its memory.
pub struct Sid {
    pub psid: PSID,
    _memory: LocalMem,
}

pub fn parse_sid(text: &str) -> Result<Sid, String> {
    let wide_text = wide(text);
    let mut psid = PSID::default();
    unsafe { ConvertStringSidToSidW(PCWSTR(wide_text.as_ptr()), &mut psid) }
        .map_err(|_| format!("Not a valid account id: {text}"))?;
    Ok(Sid { psid, _memory: LocalMem(psid.0) })
}

/// The user SID of a process, given a handle with query access.
pub fn process_user_sid(process: HANDLE) -> Result<String, String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(process, TOKEN_QUERY, &mut token).map_err(|e| e.message())?;
        let token = Owned::new(token);
        let mut needed = 0;
        // The first call only reports the size, and "fails" by design.
        let _ = GetTokenInformation(*token, TokenUser, None, 0, &mut needed);
        // u64 storage keeps TOKEN_USER properly aligned.
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
        GetTokenInformation(*token, TokenUser, Some(buffer.as_mut_ptr().cast()), needed, &mut needed)
            .map_err(|e| e.message())?;
        sid_to_string((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

pub fn current_user_sid() -> Result<String, String> {
    process_user_sid(unsafe { GetCurrentProcess() })
}

/// "DOMAIN\name" for a SID, or the SID itself when Windows cannot name it.
pub fn account_name(sid_text: &str) -> String {
    let Ok(sid) = parse_sid(sid_text) else { return sid_text.to_string() };
    let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
    let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
    let mut kind = SID_NAME_USE::default();
    let found = unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid.psid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut kind,
        )
    };
    match found {
        Ok(()) if domain[0] != 0 => format!("{}\\{}", from_wide(&domain), from_wide(&name)),
        Ok(()) => from_wide(&name),
        Err(_) => sid_text.to_string(),
    }
}

/// The SID of a local account.
pub fn local_account_sid(user: &str) -> Result<String, String> {
    let full = wide(&format!("{}\\{user}", computer_name()));
    let mut sid = [0u64; 16];
    let mut sid_len = std::mem::size_of_val(&sid) as u32;
    let mut domain = [0u16; 257];
    let mut domain_len = domain.len() as u32;
    let mut kind = SID_NAME_USE::default();
    let psid = PSID(sid.as_mut_ptr().cast());
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            PCWSTR(full.as_ptr()),
            Some(psid),
            &mut sid_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut kind,
        )
        .map_err(|e| e.message())?;
    }
    sid_to_string(psid)
}

pub fn computer_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "localhost".into())
}
