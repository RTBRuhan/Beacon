//! The optional "BeaconGuest" account: network access only, hidden, no sign-in.

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::NetworkManagement::NetManagement::{
    NetUserAdd, NetUserDel, NetUserSetInfo, UF_DONT_EXPIRE_PASSWD, UF_NORMAL_ACCOUNT, UF_PASSWD_CANT_CHANGE,
    UF_SCRIPT, USER_ACCOUNT_FLAGS, USER_INFO_1, USER_INFO_1003, USER_PRIV_USER,
};
use windows::Win32::Security::Authentication::Identity::{
    LsaAddAccountRights, LsaClose, LsaNtStatusToWinError, LsaOpenPolicy, LsaRemoveAccountRights, LSA_HANDLE,
    LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, POLICY_CREATE_ACCOUNT, POLICY_LOOKUP_NAMES,
};
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows::Win32::System::Registry::{
    RegDeleteKeyValueW, RegSetKeyValueW, HKEY_LOCAL_MACHINE, REG_DWORD,
};

use crate::netinfo::local_users;
use crate::winutil::{local_account_sid, parse_sid, wide, win32_message};

pub const NAME: &str = "BeaconGuest";
pub const COMMENT: &str = "Beacon guest account (made by Beacon)";

const SIGN_IN_HIDE_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList";
const DENIED_RIGHTS: [&str; 2] = ["SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight"];
const PASSWORD_GROUPS: usize = 4;
/// Letters and digits that cannot be confused when typed on a phone.
const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub struct Guest {
    pub sid: String,
    /// False when somebody else made an account with this name.
    pub ours: bool,
}

pub fn find() -> Result<Option<Guest>, String> {
    let Some(user) = local_users()?.into_iter().find(|u| u.name.eq_ignore_ascii_case(NAME)) else {
        return Ok(None);
    };
    Ok(Some(Guest { sid: local_account_sid(NAME)?, ours: user.comment == COMMENT }))
}

/// The guest made by Beacon. Any other account of that name is never touched.
pub fn ours() -> Result<Option<Guest>, String> {
    match find()? {
        Some(guest) if !guest.ours => Err(format!(
            "An account called {NAME} already exists that Beacon did not make. Beacon will not change it."
        )),
        other => Ok(other),
    }
}

pub fn random_bytes(buffer: &mut [u8]) -> Result<(), String> {
    unsafe { BCryptGenRandom(None, buffer, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
        .ok()
        .map_err(|e| e.message())
}

/// Uniformly random characters (biased bytes are thrown away).
fn random_characters(count: usize) -> Result<Vec<u8>, String> {
    let limit = 256 - 256 % ALPHABET.len();
    let mut chosen = Vec::with_capacity(count);
    let mut byte = [0u8];
    while chosen.len() < count {
        random_bytes(&mut byte)?;
        if usize::from(byte[0]) < limit {
            chosen.push(ALPHABET[usize::from(byte[0]) % ALPHABET.len()]);
        }
    }
    Ok(chosen)
}

/// Four groups such as "kP7m-...". About 90 bits, and it meets Windows' complexity rules.
pub fn generate_password() -> Result<String, String> {
    loop {
        let characters = random_characters(PASSWORD_GROUPS * 4)?;
        let password = characters
            .chunks(4)
            .map(|group| String::from_utf8_lossy(group).into_owned())
            .collect::<Vec<_>>()
            .join("-");
        if check_password(&password).is_ok() {
            return Ok(password);
        }
    }
}

pub fn check_password(password: &str) -> Result<(), String> {
    let has = |test: fn(&char) -> bool| password.chars().any(|c| test(&c));
    let strong = (16..=64).contains(&password.len())
        && password.chars().all(|c| c.is_ascii_graphic())
        && has(char::is_ascii_lowercase)
        && has(char::is_ascii_uppercase)
        && has(char::is_ascii_digit)
        && has(char::is_ascii_punctuation);
    strong.then_some(()).ok_or_else(|| "The password is not strong enough.".to_string())
}

fn lsa_check(status: windows::Win32::Foundation::NTSTATUS) -> Result<(), String> {
    match unsafe { LsaNtStatusToWinError(status) } {
        0 => Ok(()),
        // Removing rights from an account that has none.
        2 => Ok(()),
        code => Err(win32_message(code)),
    }
}

/// Blocks (or, with `block` false, forgets) keyboard and Remote Desktop sign-in for the account.
fn set_sign_in_block(sid: &str, block: bool) -> Result<(), String> {
    let sid = parse_sid(sid)?;
    let attributes = LSA_OBJECT_ATTRIBUTES::default();
    let mut policy = LSA_HANDLE::default();
    lsa_check(unsafe {
        LsaOpenPolicy(None, &attributes, (POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES) as u32, &mut policy)
    })?;
    let mut names: Vec<Vec<u16>> = DENIED_RIGHTS.iter().map(|r| wide(r)).collect();
    let rights: Vec<LSA_UNICODE_STRING> = names
        .iter_mut()
        .map(|n| LSA_UNICODE_STRING {
            Length: ((n.len() - 1) * 2) as u16,
            MaximumLength: (n.len() * 2) as u16,
            Buffer: PWSTR(n.as_mut_ptr()),
        })
        .collect();
    let status = unsafe {
        if block {
            LsaAddAccountRights(policy, sid.psid, &rights)
        } else {
            LsaRemoveAccountRights(policy, sid.psid, true, None)
        }
    };
    let result = lsa_check(status);
    let _ = unsafe { LsaClose(policy) };
    result
}

fn hide_from_sign_in_screen() -> Result<(), String> {
    let (key, value) = (wide(SIGN_IN_HIDE_KEY), wide(NAME));
    let hidden = 0u32;
    let status = unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(value.as_ptr()),
            REG_DWORD.0,
            Some((&hidden as *const u32).cast()),
            4,
        )
    };
    match status.0 {
        0 => Ok(()),
        code => Err(win32_message(code)),
    }
}

fn delete_account() -> Result<(), String> {
    let name = wide(NAME);
    match unsafe { NetUserDel(PCWSTR::null(), PCWSTR(name.as_ptr())) } {
        0 => Ok(()),
        code => Err(format!("Could not delete the guest account: {}", win32_message(code))),
    }
}

/// Makes the account and returns its id. If any protection cannot be applied, everything is
/// removed again.
pub fn create(password: &str) -> Result<String, String> {
    check_password(password)?;
    if find()?.is_some() {
        return Err(format!("An account called {NAME} already exists."));
    }
    let (mut name, mut secret, mut comment) = (wide(NAME), wide(password), wide(COMMENT));
    let info = USER_INFO_1 {
        usri1_name: PWSTR(name.as_mut_ptr()),
        usri1_password: PWSTR(secret.as_mut_ptr()),
        usri1_priv: USER_PRIV_USER,
        usri1_comment: PWSTR(comment.as_mut_ptr()),
        usri1_flags: USER_ACCOUNT_FLAGS(UF_SCRIPT.0 | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD.0 | UF_PASSWD_CANT_CHANGE.0),
        ..Default::default()
    };
    let status = unsafe { NetUserAdd(PCWSTR::null(), 1, (&info as *const USER_INFO_1).cast(), None) };
    if status != 0 {
        return Err(format!("Could not create the guest account: {}", win32_message(status)));
    }
    let mut made = None;
    let mut protect = || -> Result<String, String> {
        let sid = local_account_sid(NAME)?;
        made = Some(sid.clone());
        set_sign_in_block(&sid, true)?;
        hide_from_sign_in_screen()?;
        Ok(sid)
    };
    protect().map_err(|error| {
        // The account goes first, so it can never be left able to sign in.
        let removal = delete_account()
            .and_then(|()| made.as_deref().map_or(Ok(()), forget_leftovers))
            .err()
            .map(|e| format!(" {e}"))
            .unwrap_or_default();
        format!("Could not secure the guest account, so it was not kept: {error}{removal}")
    })
}

pub fn set_password(password: &str) -> Result<(), String> {
    check_password(password)?;
    if ours()?.is_none() {
        return Err("There is no guest account yet.".into());
    }
    let (name, mut secret) = (wide(NAME), wide(password));
    let info = USER_INFO_1003 { usri1003_password: PWSTR(secret.as_mut_ptr()) };
    let status = unsafe {
        NetUserSetInfo(PCWSTR::null(), PCWSTR(name.as_ptr()), 1003, (&info as *const USER_INFO_1003).cast(), None)
    };
    match status {
        0 => Ok(()),
        code => Err(format!("Could not change the password: {}", win32_message(code))),
    }
}

/// Removes the sign-in block and hidden-user setting of an account that no longer exists.
pub fn forget_leftovers(sid: &str) -> Result<(), String> {
    set_sign_in_block(sid, false)?;
    // A new account of this name still needs to stay hidden.
    if find()?.is_some() {
        return Ok(());
    }
    let (key, value) = (wide(SIGN_IN_HIDE_KEY), wide(NAME));
    let status = unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, PCWSTR(key.as_ptr()), PCWSTR(value.as_ptr())) };
    // 2 = the value is already gone.
    match status.0 {
        0 | 2 => Ok(()),
        code => Err(win32_message(code)),
    }
}

/// Deletes the account Beacon made. The account goes first: if that fails, its sign-in block
/// stays. The inner result reports leftovers that could not be cleaned afterwards.
pub fn delete(sid: &str) -> Result<Result<(), String>, String> {
    if !ours()?.is_some_and(|g| g.sid == sid) {
        return Err("That is not Beacon's guest account.".into());
    }
    delete_account()?;
    Ok(forget_leftovers(sid))
}

/// A local account id of this PC that no longer belongs to any account.
pub fn is_former_account(sid: &str, machine: &str, still_named: bool) -> bool {
    let id = sid.strip_prefix(machine).and_then(|rest| rest.strip_prefix('-'));
    !still_named && id.and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| n >= 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_passwords_are_strong_and_differ() {
        let (a, b) = (generate_password().unwrap(), generate_password().unwrap());
        assert_ne!(a, b);
        assert!(check_password(&a).is_ok());
        assert_eq!(a.len(), 19);
    }

    #[test]
    fn only_vanished_accounts_of_this_pc_count_as_former() {
        let machine = "S-1-5-21-1-2-3";
        assert!(is_former_account("S-1-5-21-1-2-3-1007", machine, false));
        assert!(!is_former_account("S-1-5-21-1-2-3-1007", machine, true));
        for other in ["S-1-5-21-1-2-33-1007", "S-1-5-21-1-2-3-501", "S-1-1-0", "S-1-5-32-545", ""] {
            assert!(!is_former_account(other, machine, false), "{other}");
        }
    }

    #[test]
    fn weak_passwords_are_refused() {
        for bad in ["", "Short-1a", "alllowercase-1234", "NoDigitsHere-Abcd", "NoSymbol1234Abcdef", "Has space-1234Abcd"] {
            assert!(check_password(bad).is_err(), "{bad:?}");
        }
    }
}
