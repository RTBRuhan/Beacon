//! Read-only facts about this PC and other computers, shaped for the window.

use serde::Serialize;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::NetworkManagement::WNet::{
    WNetAddConnection3W, WNetGetConnectionW, CONNECT_INTERACTIVE, CONNECT_PROMPT, NETRESOURCEW, RESOURCETYPE_ANY,
};
use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetLogicalDrives, GetVolumeInformationW};
use windows::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_Music, FOLDERID_Pictures, FOLDERID_Videos,
};

use crate::discovery::{self, Computer};
use crate::elevated::guest;
use crate::files::drive_type;
use crate::firewall;
use crate::netinfo::{self, Category, Network};
use crate::paths::{known_folder, real_path, shareable_folder, Policy};
use crate::policy::{check_share_name, guest_can_use, risk_of_share, suggest_share_name, Access, Risk};
use crate::sharemap::{self, Affected, Shared};
use crate::shares::{enumerate, local_shares, LocalShare};
use crate::store::Ledger;
use crate::winutil::{account_name, computer_name, from_wide, wide, win32_message};

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;

#[derive(Serialize)]
pub struct Place {
    name: String,
    path: String,
    kind: &'static str,
}

pub fn places() -> Vec<Place> {
    [
        ("Desktop", FOLDERID_Desktop, "desktop"),
        ("Documents", FOLDERID_Documents, "documents"),
        ("Downloads", FOLDERID_Downloads, "downloads"),
        ("Pictures", FOLDERID_Pictures, "pictures"),
        ("Music", FOLDERID_Music, "music"),
        ("Videos", FOLDERID_Videos, "videos"),
    ]
    .into_iter()
    .filter_map(|(name, id, kind)| {
        let path = known_folder(&id)?.to_string_lossy().into_owned();
        Some(Place { name: name.into(), path, kind })
    })
    .collect()
}

#[derive(Serialize)]
pub struct Drive {
    name: String,
    path: String,
    kind: &'static str,
    total: u64,
    free: u64,
}

/// The `\\computer\share` behind a mapped drive letter.
fn mapped_target(letter: &str) -> Option<String> {
    let local = wide(letter);
    let mut remote = [0u16; 1024];
    let mut length = remote.len() as u32;
    let status =
        unsafe { WNetGetConnectionW(PCWSTR(local.as_ptr()), Some(PWSTR(remote.as_mut_ptr())), &mut length) };
    (status.0 == 0).then(|| from_wide(&remote))
}

fn volume_label(root: &[u16]) -> String {
    let mut label = [0u16; 261];
    let read =
        unsafe { GetVolumeInformationW(PCWSTR(root.as_ptr()), Some(&mut label), None, None, None, None) };
    if read.is_ok() {
        from_wide(&label)
    } else {
        String::new()
    }
}

fn space(root: &[u16]) -> (u64, u64) {
    let (mut free, mut total) = (0u64, 0u64);
    // An empty card reader has no size; zeros are shown as unknown.
    let read = unsafe { GetDiskFreeSpaceExW(PCWSTR(root.as_ptr()), Some(&mut free), Some(&mut total), None) };
    if read.is_ok() {
        (total, free)
    } else {
        (0, 0)
    }
}

pub fn drives() -> Vec<Drive> {
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|bit| mask & (1 << bit) != 0)
        .map(|bit| {
            let letter = format!("{}:", char::from(b'A' + bit));
            let path = format!(r"{letter}\");
            let root = wide(&path);
            let kind = match drive_type(&path) {
                DRIVE_REMOTE => "network",
                DRIVE_REMOVABLE => "removable",
                DRIVE_FIXED => "disk",
                _ => "other",
            };
            // A disconnected network drive can stall for a long time, so it is not queried.
            let (label, (total, free)) = if kind == "network" {
                (mapped_target(&letter).unwrap_or_default(), (0, 0))
            } else {
                (volume_label(&root), space(&root))
            };
            let title = if label.is_empty() { "Local Disk".to_string() } else { label };
            Drive { name: format!("{title} ({letter})"), path, kind, total, free }
        })
        .collect()
}

/// The computer part of `\\computer\share`.
fn host_of(unc: &str) -> Option<&str> {
    unc.strip_prefix(r"\\")?.split('\\').next().filter(|h| !h.is_empty())
}

/// Found by scanning, plus the computers behind mapped drives and those typed by the person.
pub fn computers(typed: &[String]) -> Result<Vec<Computer>, String> {
    // Only Private networks are searched.
    let mut networks = netinfo::networks()?;
    networks.retain(|n| n.category == Category::Private);
    let mut found = discovery::scan(&netinfo::trusted_addresses(&networks));
    let mapped = drives()
        .into_iter()
        .filter(|d| d.kind == "network")
        .filter_map(|d| mapped_target(&d.path[..2]))
        .filter_map(|target| host_of(&target).map(str::to_string));
    for host in mapped.chain(typed.iter().cloned()) {
        let known = found.iter().any(|c| c.host.eq_ignore_ascii_case(&host) || c.ip == host);
        if !known {
            found.push(Computer { host, ip: String::new() });
        }
    }
    let own = computer_name();
    found.retain(|c| !c.host.eq_ignore_ascii_case(&own));
    Ok(found)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteShares {
    needs_sign_in: bool,
    shares: Vec<String>,
}

pub fn computer_shares(host: &str) -> Result<RemoteShares, String> {
    if !discovery::valid_host(host) {
        return Err("That is not a computer name or address.".into());
    }
    match enumerate(Some(host)) {
        Ok(entries) => Ok(RemoteShares {
            needs_sign_in: false,
            shares: entries.into_iter().filter(|e| e.is_user_folder()).map(|e| e.name).collect(),
        }),
        // Access denied, wrong password, or a session under another name.
        Err(5 | 86 | 1219 | 1326 | 2242) => Ok(RemoteShares { needs_sign_in: true, shares: Vec::new() }),
        Err(53 | 51 | 1231) => Err(format!("{host} cannot be reached. It may be off or asleep.")),
        Err(code) => Err(win32_message(code)),
    }
}

/// Shows Windows' own sign-in box. Beacon never sees the password.
pub fn sign_in(window: HWND, host: &str) -> Result<(), String> {
    if !discovery::valid_host(host) {
        return Err("That is not a computer name or address.".into());
    }
    let mut remote = wide(&format!(r"\\{host}\IPC$"));
    let resource =
        NETRESOURCEW { dwType: RESOURCETYPE_ANY, lpRemoteName: PWSTR(remote.as_mut_ptr()), ..Default::default() };
    let status = unsafe {
        WNetAddConnection3W(
            Some(window),
            &resource,
            PCWSTR::null(),
            PCWSTR::null(),
            CONNECT_INTERACTIVE | CONNECT_PROMPT,
        )
    };
    // 1223 = the person closed the box.
    match status.0 {
        0 | 1223 => Ok(()),
        code => Err(win32_message(code)),
    }
}

/// The strongest access anyone has on a share, in the words the window uses.
pub fn level_of(share: &LocalShare) -> &'static str {
    match share.aces.iter().filter(|a| a.allow).map(|a| a.access).max() {
        Some(Access::Full) => "Full control",
        Some(Access::Change) => "Can edit",
        Some(Access::Read) => "View only",
        None => "No access",
    }
}

#[derive(Serialize)]
pub struct Person {
    name: String,
    level: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareView {
    name: String,
    path: String,
    by_beacon: bool,
    level: &'static str,
    people: Vec<Person>,
    risk: &'static str,
    risk_text: &'static str,
    expires: Option<u64>,
    can_change_to_view: bool,
    guest: bool,
}

fn view_of(share: LocalShare, ledger: &Ledger, guest_sid: Option<&str>) -> ShareView {
    let level = level_of(&share);
    let (risk, risk_text) = match risk_of_share(&share.aces) {
        Risk::High => ("high", "Anyone on your network may be able to change or delete these files."),
        Risk::Medium => ("medium", "Anyone on your network may be able to look at these files."),
        Risk::Ok => ("ok", "Only the accounts listed here can get in."),
    };
    let people = share
        .aces
        .iter()
        .filter(|a| a.allow)
        .map(|a| Person {
            name: account_name(&a.sid),
            level: match a.access {
                Access::Full => "Full control",
                Access::Change => "Can edit",
                Access::Read => "View only",
            },
        })
        .collect();
    ShareView {
        expires: share.by_beacon().then(|| ledger.expiry_of(&share.name)).flatten(),
        can_change_to_view: level != "View only" || risk != "ok",
        guest: guest_sid.is_some_and(|sid| share.grants(sid)),
        by_beacon: share.by_beacon(),
        name: share.name,
        path: share.path,
        level,
        people,
        risk,
        risk_text,
    }
}

fn guest_sid() -> Option<String> {
    // Only used to label shares; if accounts cannot be read, no share is labelled.
    guest::find().ok().flatten().filter(|g| g.ours).map(|g| g.sid)
}

/// Every share with its real location, for working out what reaches a folder.
pub fn share_index() -> Result<Vec<Shared>, String> {
    Ok(local_shares()?.into_iter().map(|s| Shared::new(s.name.clone(), level_of(&s), s.path)).collect())
}

/// The written path and where it really leads.
pub fn path_forms(path: &str) -> Vec<String> {
    let real = real_path(std::path::Path::new(path));
    std::iter::once(path.to_string()).chain(real.map(|p| p.to_string_lossy().into_owned())).collect()
}

/// Shares that moving, renaming or deleting these items would break.
pub fn affected_shares(paths: &[String]) -> Result<Vec<Affected>, String> {
    // Moving a link leaves its target where it was, so only the link's own path counts.
    let is_link = |p: &str| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
    let forms: Vec<String> = paths
        .iter()
        .flat_map(|p| if is_link(p) { vec![p.clone()] } else { path_forms(p) })
        .collect();
    Ok(sharemap::inside(&share_index()?, &forms))
}

/// Existing shares the guest account could open as soon as it exists.
fn guest_reach(shares: &[LocalShare]) -> Vec<String> {
    shares.iter().filter(|s| guest_can_use(&s.aces)).map(|s| s.name.clone()).collect()
}

pub fn share_views(ledger: &Ledger) -> Result<Vec<ShareView>, String> {
    let guest = guest_sid();
    Ok(local_shares()?.into_iter().map(|s| view_of(s, ledger, guest.as_deref())).collect())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareOptions {
    refusal: Option<String>,
    suggested_name: String,
    existing: Vec<String>,
    guest_exists: bool,
    guest_blocked: Option<String>,
    guest_reach: Vec<String>,
}

fn public_network_reason(networks: &[Network]) -> Option<String> {
    networks.iter().find(|n| n.category == Category::Public).map(|n| {
        format!(
            "You are on a Public network (\"{}\"). Sharing is off so strangers cannot reach your files. If this is your home or office network, set it to Private in Windows Settings > Network.",
            n.name
        )
    })
}

/// Everything the share sheet needs to know before asking for permission.
pub fn share_options(path: &str, policy: &Policy) -> Result<ShareOptions, String> {
    let shares = local_shares()?;
    let folder = shareable_folder(path, policy);
    let refusal = public_network_reason(&netinfo::networks()?).or_else(|| folder.as_ref().err().cloned());
    let names: Vec<String> = enumerate(None).map_err(win32_message)?.into_iter().map(|e| e.name).collect();
    let folder_name = std::path::Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned());
    let suggested_name = suggest_share_name(&folder_name.unwrap_or_default(), &names);
    debug_assert!(check_share_name(&suggested_name).is_ok());
    let guest_reach = guest_reach(&shares);
    let existing = shares
        .into_iter()
        .filter(|s| s.path.eq_ignore_ascii_case(path))
        .map(|s| s.name)
        .collect();
    let guest = guest::find()?;
    Ok(ShareOptions {
        refusal,
        suggested_name,
        existing,
        guest_exists: guest.as_ref().is_some_and(|g| g.ours),
        guest_blocked: guest
            .filter(|g| !g.ours)
            .map(|_| format!("Another account is already called {}.", guest::NAME)),
        guest_reach,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Safety {
    networks: Vec<Network>,
    firewall_allowed: bool,
    smb1_off: bool,
    guest_off: bool,
    risky: Vec<ShareView>,
    guest_exists: bool,
    guest_blocked: bool,
    guest_reach: Vec<String>,
}

pub fn safety(ledger: &Ledger) -> Result<Safety, String> {
    let users = netinfo::local_users()?;
    let guest = guest::find()?;
    let rules: Vec<_> = firewall::rules()?.into_iter().map(|l| l.rule).collect();
    Ok(Safety {
        guest_reach: guest_reach(&local_shares()?),
        networks: netinfo::networks()?,
        firewall_allowed: firewall::file_sharing_allowed(&rules),
        smb1_off: netinfo::smb1_off(),
        guest_off: netinfo::builtin_guest_off(&users),
        risky: share_views(ledger)?.into_iter().filter(|s| s.risk != "ok").collect(),
        guest_exists: guest.as_ref().is_some_and(|g| g.ours),
        guest_blocked: guest.is_some_and(|g| !g.ours),
    })
}

#[derive(Serialize)]
pub struct Connection {
    computer: String,
    addresses: Vec<String>,
    user: String,
}

pub fn connection() -> Result<Connection, String> {
    let networks = netinfo::networks()?;
    let computer = computer_name();
    let user = std::env::var("USERNAME").unwrap_or_default();
    Ok(Connection {
        addresses: netinfo::trusted_addresses(&networks).iter().map(ToString::to_string).collect(),
        user: format!("{computer}\\{user}"),
        computer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_paths_give_their_computer() {
        assert_eq!(host_of(r"\\nas\media\x"), Some("nas"));
        assert_eq!(host_of(r"C:\x"), None);
    }

    // Read-only look at the real PC: proves the queries work without administrator rights.
    #[test]
    fn this_pcs_state_can_be_read_without_administrator_rights() {
        let shares = local_shares().unwrap();
        let report = safety(&Ledger::default()).unwrap();
        println!("shares: {}", shares.len());
        for share in &shares {
            println!("  {} -> {} [{}] risk {:?}", share.name, share.path, level_of(share), risk_of_share(&share.aces));
        }
        println!(
            "networks {:?}, firewall allowed {}, smb1 off {}, guest off {}",
            report.networks.iter().map(|n| n.category).collect::<Vec<_>>(),
            report.firewall_allowed,
            report.smb1_off,
            report.guest_off
        );
        println!("drives {}, places {}", drives().len(), places().len());
    }
}
