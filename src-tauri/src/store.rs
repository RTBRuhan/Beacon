//! Beacon's own data, kept only in `beacon-data` beside the program.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

use crate::protocol::Change;
use crate::winutil::LocalMem;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub show_hidden: bool,
    pub grid_view: bool,
    pub added_computers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub at: u64,
    #[serde(flatten)]
    pub change: Change,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Ledger {
    pub entries: Vec<LedgerEntry>,
}

impl Ledger {
    fn changes(&self) -> impl DoubleEndedIterator<Item = &Change> {
        self.entries.iter().map(|e| &e.change)
    }

    /// When a share made by Beacon is due to switch off.
    pub fn expiry_of(&self, share: &str) -> Option<u64> {
        self.changes()
            .rev()
            .find_map(|change| match change {
                Change::Shared { name, expires, .. } if name.eq_ignore_ascii_case(share) => Some(*expires),
                Change::Unshared { name, .. } if name.eq_ignore_ascii_case(share) => Some(None),
                _ => None,
            })
            .flatten()
    }

    /// Folders that received a guest permission which may still be there.
    pub fn guest_folders(&self) -> Vec<String> {
        let mut folders: Vec<String> = Vec::new();
        for change in self.changes() {
            match change {
                Change::FolderAccessAdded { path } if !folders.contains(path) => folders.push(path.clone()),
                Change::FolderAccessRemoved { path } => folders.retain(|f| f != path),
                _ => {}
            }
        }
        folders
    }

    /// Firewall rules Beacon switched on and has not switched back off.
    pub fn firewall_rules(&self) -> Vec<String> {
        let mut rules: Vec<String> = Vec::new();
        for change in self.changes() {
            match change {
                Change::FirewallAllowed { rules: added } => {
                    rules.extend(added.iter().filter(|r| !rules.contains(r)).cloned().collect::<Vec<_>>())
                }
                Change::FirewallReverted => rules.clear(),
                _ => {}
            }
        }
        rules
    }

    /// Every account id the Beacon guest has had.
    pub fn guest_sids(&self) -> Vec<String> {
        let mut sids: Vec<String> = Vec::new();
        for change in self.changes() {
            if let Change::GuestCreated { sid } = change {
                if !sid.is_empty() && !sids.contains(sid) {
                    sids.push(sid.clone());
                }
            }
        }
        sids
    }
}

pub struct Store {
    folder: PathBuf,
}

fn now_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Store {
    /// Creates the data folder and proves it can be written to.
    pub fn open(beside: &Path) -> io::Result<Store> {
        let folder = beside.join("beacon-data");
        fs::create_dir_all(&folder)?;
        let probe = folder.join("write-test");
        fs::write(&probe, b"ok")?;
        fs::remove_file(probe)?;
        Ok(Store { folder })
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    fn write_whole(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let temporary = self.folder.join(format!("{name}.new"));
        fs::write(&temporary, bytes)?;
        fs::rename(temporary, self.folder.join(name))
    }

    /// Reads a JSON file. A missing file gives the default; a damaged one is set aside, not lost.
    fn read_json<T: Default + for<'de> Deserialize<'de>>(&self, name: &str) -> io::Result<T> {
        let path = self.folder.join(name);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
            Err(e) => return Err(e),
        };
        match serde_json::from_slice(&bytes) {
            Ok(value) => Ok(value),
            Err(_) => {
                fs::rename(&path, self.folder.join(format!("{name}.damaged-{}", now_seconds())))?;
                Ok(T::default())
            }
        }
    }

    fn write_json<T: Serialize>(&self, name: &str, value: &T) -> io::Result<()> {
        self.write_whole(name, &serde_json::to_vec_pretty(value)?)
    }

    pub fn settings(&self) -> io::Result<Settings> {
        self.read_json("settings.json")
    }

    pub fn save_settings(&self, settings: &Settings) -> io::Result<()> {
        self.write_json("settings.json", settings)
    }

    pub fn ledger(&self) -> io::Result<Ledger> {
        self.read_json("ledger.json")
    }

    pub fn record(&self, changes: &[Change]) -> io::Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let mut ledger = self.ledger()?;
        let at = now_seconds();
        ledger.entries.extend(changes.iter().map(|change| LedgerEntry { at, change: change.clone() }));
        self.write_json("ledger.json", &ledger)
    }

    pub fn save_guest_password(&self, password: &str) -> io::Result<()> {
        self.write_whole("guest.bin", &protect(password.as_bytes(), true)?)
    }

    pub fn guest_password(&self) -> io::Result<Option<String>> {
        match fs::read(self.folder.join("guest.bin")) {
            Ok(sealed) => Ok(Some(String::from_utf8_lossy(&protect(&sealed, false)?).into_owned())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn forget_guest_password(&self) -> io::Result<()> {
        match fs::remove_file(self.folder.join("guest.bin")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// Windows DPAPI: only this Windows user on this PC can open the result.
fn protect(input: &[u8], seal: bool) -> io::Result<Vec<u8>> {
    let source = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_ptr().cast_mut() };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let result = unsafe {
        if seal {
            CryptProtectData(&source, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        } else {
            CryptUnprotectData(&source, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        }
    };
    result.map_err(|e| io::Error::other(e.message()))?;
    let _memory = LocalMem(output.pbData.cast());
    Ok(unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    #[test]
    fn ledger_tracks_expiry_guest_folders_and_firewall() {
        let dir = TempDir::new("ledger");
        let store = Store::open(dir.path()).unwrap();
        store
            .record(&[
                Change::Shared { name: "Pics".into(), path: r"D:\Pics".into(), expires: Some(99) },
                Change::FolderAccessAdded { path: r"D:\Pics".into() },
                Change::FirewallAllowed { rules: vec!["a".into()] },
                Change::GuestCreated { sid: "S-1-5-21-1-1001".into() },
            ])
            .unwrap();
        let ledger = store.ledger().unwrap();
        assert_eq!(ledger.expiry_of("pics"), Some(99));
        assert_eq!(ledger.guest_folders(), vec![r"D:\Pics".to_string()]);
        assert_eq!(ledger.firewall_rules(), ["a"]);
        assert_eq!(ledger.guest_sids(), ["S-1-5-21-1-1001"]);

        store
            .record(&[
                Change::Unshared { name: "Pics".into(), path: r"D:\Pics".into(), previous_permissions: String::new() },
                Change::FolderAccessRemoved { path: r"D:\Pics".into() },
                Change::FirewallReverted,
            ])
            .unwrap();
        let ledger = store.ledger().unwrap();
        assert_eq!(ledger.expiry_of("Pics"), None);
        assert!(ledger.guest_folders().is_empty());
        assert!(ledger.firewall_rules().is_empty());
    }

    #[test]
    fn a_damaged_ledger_is_kept_aside() {
        let dir = TempDir::new("damaged");
        let store = Store::open(dir.path()).unwrap();
        fs::write(store.folder().join("ledger.json"), "{not json").unwrap();
        assert!(store.ledger().unwrap().entries.is_empty());
        let kept = fs::read_dir(store.folder()).unwrap().flatten().any(|f| {
            f.file_name().to_string_lossy().starts_with("ledger.json.damaged")
        });
        assert!(kept);
    }

    #[test]
    fn guest_password_is_encrypted_on_disk() {
        let dir = TempDir::new("secret");
        let store = Store::open(dir.path()).unwrap();
        store.save_guest_password("Sample-Pass-1234").unwrap();
        let raw = fs::read(store.folder().join("guest.bin")).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("Sample-Pass"));
        assert_eq!(store.guest_password().unwrap().as_deref(), Some("Sample-Pass-1234"));
        store.forget_guest_password().unwrap();
        assert_eq!(store.guest_password().unwrap(), None);
    }
}
