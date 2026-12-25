//! Carries out the closed list of operations, checking everything again.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::UI::Shell::FOLDERID_System;

use super::held::HeldFolder;
use super::{folder, guest, share, task};
use crate::firewall;
use crate::netinfo::{self, Category};
use crate::paths::{known_folder, Policy};
use crate::policy::check_share_name;
use crate::protocol::{Change, Expiry, Known, Level, Op, Reply, Request, Who};
use crate::shares::{enumerate, local_shares, LocalShare};
use crate::winutil::account_name;

struct Session<'a> {
    /// SID of the person using Beacon, taken from their process, not from the request.
    owner: &'a str,
    known: Known,
    reply: Reply,
    /// Set once folder permissions were tidied with warnings, by a clean-up operation.
    tidied: bool,
}

/// Seconds since 1970 at which a share should switch off.
pub fn expiry_time(expiry: Expiry, now: u64, seconds_since_midnight: u64) -> Option<u64> {
    match expiry {
        Expiry::Never => None,
        Expiry::InOneHour => Some(now + 3600),
        Expiry::EndOfDay => Some(now + 86_400 - seconds_since_midnight.min(86_399)),
    }
}

fn chosen_expiry(expiry: Expiry) -> Result<Option<u64>, String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs();
    let local = unsafe { GetLocalTime() };
    let since_midnight =
        u64::from(local.wHour) * 3600 + u64::from(local.wMinute) * 60 + u64::from(local.wSecond);
    Ok(expiry_time(expiry, now, since_midnight))
}

fn refuse_on_public_network() -> Result<(), String> {
    match netinfo::networks()?.iter().find(|n| n.category == Category::Public) {
        Some(network) => Err(format!(
            "\"{}\" is a Public network. Sharing stays off so strangers cannot reach your files.",
            network.name
        )),
        None => Ok(()),
    }
}

impl Session<'_> {
    fn changed(&mut self, change: Change) {
        self.reply.changes.push(change);
    }

    fn warn<T>(&mut self, result: Result<T, String>) {
        if let Err(error) = result {
            self.reply.warnings.push(error);
        }
    }

    /// Accounts Beacon's guest had that have since been deleted outside Beacon.
    fn former_guests(&self) -> Result<Vec<String>, String> {
        if self.known.guests.is_empty() {
            return Ok(Vec::new());
        }
        let machine = netinfo::machine_sid()?;
        Ok(self
            .known
            .guests
            .iter()
            .filter(|sid| guest::is_former_account(sid, &machine, account_name(sid) != **sid))
            .cloned()
            .collect())
    }

    /// Lowers or removes guest entries that no share needs any more, on one folder.
    /// `Ok(true)` means no guest entry is left on it.
    fn tidy_folder(&self, path: &str, current: Option<&str>, former: &[String]) -> Result<bool, String> {
        let held = HeldFolder::open(path)?;
        let mut clear = true;
        if let Some(sid) = current {
            let needed = folder::needed_level(held.path(), &local_shares()?, sid);
            clear &= folder::reduce(&held, sid, needed)?;
        }
        for sid in former {
            clear &= folder::reduce(&held, sid, None)?;
        }
        Ok(clear)
    }

    /// Tidies the folders Beacon once granted. With `report`, every folder that could not be
    /// checked becomes a warning; without it they are simply tried again another time.
    fn tidy(&mut self, extra: &[String], report: bool) {
        let found = guest::ours().and_then(|g| Ok((g.map(|g| g.sid), self.former_guests()?)));
        let (current, former) = match found {
            Ok(found) => found,
            Err(error) => {
                if report {
                    self.reply.warnings.push(error);
                }
                return;
            }
        };
        if current.is_none() && former.is_empty() {
            return;
        }
        let mut folders = self.known.folders.clone();
        folders.extend(extra.iter().filter(|p| !self.known.folders.contains(p)).cloned());
        for path in &folders {
            match self.tidy_folder(path, current.as_deref(), &former) {
                Ok(true) => self.changed(Change::FolderAccessRemoved { path: path.clone() }),
                Ok(false) => {}
                // A folder that is there but cannot be locked or changed is always worth saying.
                Err(error) if report || Path::new(path).is_dir() => self.reply.warnings.push(format!(
                    "Could not check {path}, so the guest's permission may still be on it. ({error})"
                )),
                Err(_) => {}
            }
        }
    }

    fn share(&mut self, path: &str, name: &str, level: Level, who: Who, expiry: Expiry) -> Result<(), String> {
        check_share_name(name)?;
        // Held until the end: the folder that is checked is the one that is shared and changed.
        let held = HeldFolder::open(path)?;
        let real = held.path().to_string();
        Policy::current()?.check(Path::new(&real)).map_err(|r| r.explanation().to_string())?;
        refuse_on_public_network()?;
        let taken = enumerate(None).map_err(crate::winutil::win32_message)?;
        if taken.iter().any(|s| s.name.to_lowercase() == name.to_lowercase()) {
            return Err(format!("Something is already shared as \"{name}\". Choose another name."));
        }
        let guest_sid = match who {
            Who::OnlyMe => None,
            Who::MeAndGuest => Some(guest::ours()?.ok_or("Create the guest account first.")?.sid),
        };
        let sddl = share::new_share_sddl(self.owner, guest_sid.as_deref(), level)?;
        let expires = chosen_expiry(expiry)?;
        // An old timer with the same name would switch the new share off too early.
        task::remove(Some(name))?;
        share::create(name, &real, &sddl)?;

        let mut grant_failed = false;
        let mut finish = || -> Result<Option<String>, String> {
            if let Some(sid) = &guest_sid {
                let others = folder::needed_level(&real, &local_shares()?, sid);
                // Exactly what the shares of this folder need, lowering an outdated entry.
                folder::set(&held, sid, folder::highest(others, Some(level)).unwrap_or(level))
                    .inspect_err(|_| grant_failed = true)?;
            }
            let Some(at) = expires else { return Ok(None) };
            let system32 = known_folder(&FOLDERID_System).ok_or("Could not locate Windows.")?;
            let xml = task::task_xml(name, &system32.to_string_lossy(), at)?;
            task::register(name, &xml).map(Some)
        };
        match finish() {
            Ok(timer) => {
                self.changed(Change::Shared { name: name.into(), path: real.clone(), expires });
                if guest_sid.is_some() {
                    self.changed(Change::FolderAccessAdded { path: real });
                }
                if let Some(task) = timer {
                    self.changed(Change::TaskCreated { task });
                }
                Ok(())
            }
            // Fail closed: a share that is not exactly what was asked for is removed.
            Err(error) => {
                if let Err(left) = share::delete(name) {
                    self.reply.warnings.push(left);
                    self.changed(Change::Shared { name: name.into(), path: real.clone(), expires });
                }
                if let Some(sid) = &guest_sid {
                    // The entry may have been written even though the grant reported an error.
                    let removed = local_shares()
                        .and_then(|shares| folder::reduce(&held, sid, folder::needed_level(&real, &shares, sid)));
                    // A failed write may have reached some files, so the folder stays on record.
                    if grant_failed || !matches!(removed, Ok(true)) {
                        self.changed(Change::FolderAccessAdded { path: real });
                    }
                    self.warn(removed);
                }
                Err(error)
            }
        }
    }

    /// Tidies the folder of a share that has just lost or lowered the guest's access.
    fn tidy_after(&mut self, changed: &LocalShare) {
        if let Ok(Some(account)) = guest::ours() {
            if changed.grants(&account.sid) {
                match self.tidy_folder(&changed.path, Some(&account.sid), &[]) {
                    Ok(true) => self.changed(Change::FolderAccessRemoved { path: changed.path.clone() }),
                    Ok(false) => {}
                    Err(error) => self.reply.warnings.push(format!(
                        "The guest's permission may still be on {}. ({error})",
                        changed.path
                    )),
                }
            }
        }
    }

    fn unshare(&mut self, name: &str) -> Result<(), String> {
        let existing = share::get(name)?;
        share::delete(&existing.share.name)?;
        self.changed(Change::Unshared {
            name: existing.share.name.clone(),
            path: existing.share.path.clone(),
            previous_permissions: existing.sddl,
        });
        let timer = task::remove(Some(&existing.share.name));
        self.warn(timer);
        self.tidy_after(&existing.share);
        Ok(())
    }

    fn view_only(&mut self, name: &str) -> Result<(), String> {
        let existing = share::get(name)?;
        let mut permissions = share::Acl::view_only(existing.acl, self.owner)?;
        share::set_permissions(&existing.share.name, &mut permissions)?;
        self.changed(Change::MadeViewOnly { name: existing.share.name.clone(), previous_permissions: existing.sddl });
        self.tidy_after(&existing.share);
        Ok(())
    }

    fn stop_shares(&mut self) -> Result<(), String> {
        let mut failures = Vec::new();
        for share in local_shares()?.into_iter().filter(|s| s.by_beacon()) {
            if let Err(error) = self.unshare(&share.name) {
                failures.push(format!("{}: {error}", share.name));
            }
        }
        // A share that could not be stopped keeps its turn-off timer.
        if failures.is_empty() {
            let timers = task::remove(None);
            self.warn(timers);
            Ok(())
        } else {
            Err(failures.join(" "))
        }
    }

    fn stop_all(&mut self) -> Result<(), String> {
        let result = self.stop_shares();
        self.tidy(&[], true);
        self.tidied = true;
        result
    }

    fn create_guest(&mut self, password: &str) -> Result<(), String> {
        let sid = guest::create(password)?;
        self.changed(Change::GuestCreated { sid });
        Ok(())
    }

    fn remove_from_share(&self, name: &str, sid: &str) -> Result<(), String> {
        // No permission list means there is no entry to remove.
        match share::get(name)?.acl {
            Some(mut permissions) => {
                permissions.remove_account(sid)?;
                share::set_permissions(name, &mut permissions)
            }
            None => Ok(()),
        }
    }

    /// Takes the guest out of every share and folder, then deletes the account. If the account
    /// was already deleted elsewhere, its leftovers are cleaned instead.
    fn delete_guest(&mut self) -> Result<(), String> {
        self.tidied = true;
        let former = self.former_guests()?;
        let Some(account) = guest::ours()? else {
            self.tidy(&[], true);
            self.forget(&former);
            if !former.is_empty() {
                self.changed(Change::GuestDeleted);
            }
            return Ok(());
        };
        let mut places = Vec::new();
        for listed in local_shares()?.into_iter().filter(|s| s.grants(&account.sid)) {
            // Deleting the account matters most, so a share that cannot be edited does not stop it.
            let result = self
                .remove_from_share(&listed.name, &account.sid)
                .map_err(|e| format!("{}: {e}", listed.name));
            self.warn(result);
            places.push(listed.path);
        }
        self.tidy(&places, true);
        let leftovers = guest::delete(&account.sid)?;
        self.changed(Change::GuestDeleted);
        self.warn(leftovers);
        self.forget(&former);
        Ok(())
    }

    /// Cleans what is left of guest accounts that were deleted outside Beacon.
    fn forget(&mut self, former: &[String]) {
        for sid in former {
            let result = guest::forget_leftovers(sid);
            self.warn(result);
        }
    }

    fn allow_firewall(&mut self) -> Result<(), String> {
        let rules = firewall::rules()?;
        let states: Vec<_> = rules.iter().map(|l| l.rule.clone()).collect();
        if firewall::file_sharing_allowed(&states) {
            return Ok(());
        }
        let mut switched = Vec::new();
        let result = rules.iter().filter(|l| firewall::should_enable(&l.rule)).try_for_each(|live| {
            live.set_enabled(true)?;
            switched.push(live.rule.id.clone());
            Ok::<(), String>(())
        });
        let nothing = switched.is_empty();
        if !nothing {
            self.changed(Change::FirewallAllowed { rules: switched });
        }
        result?;
        if nothing {
            return Err("Windows has no Private-only file sharing rule to switch on. Turn on File and Printer Sharing in Windows settings.".into());
        }
        Ok(())
    }

    /// Switches off exactly the rules Beacon switched on.
    fn restore_firewall(&mut self) -> Result<(), String> {
        let recorded = self.known.firewall_rules.clone();
        if recorded.is_empty() {
            return Ok(());
        }
        for live in firewall::rules()?.iter().filter(|l| firewall::should_disable(&l.rule, &recorded)) {
            live.set_enabled(false)?;
        }
        self.changed(Change::FirewallReverted);
        Ok(())
    }

    /// Attempts every step even if an earlier one fails, and reports what is left.
    fn remove_everything(&mut self) -> Result<(), String> {
        let mut failures = Vec::new();
        failures.extend(self.stop_shares().err());
        failures.extend(self.delete_guest().err());
        failures.extend(self.restore_firewall().err());
        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures.join(" "))
        }
    }

    fn run(&mut self, op: Op) -> Result<(), String> {
        match op {
            Op::Share { path, name, level, who, expiry } => self.share(&path, &name, level, who, expiry),
            Op::Unshare { name } => self.unshare(&name),
            Op::ViewOnly { name } => self.view_only(&name),
            Op::StopAll {} => self.stop_all(),
            Op::CreateGuest { password } => self.create_guest(&password),
            Op::NewGuestPassword { password } => {
                guest::set_password(&password)?;
                self.changed(Change::GuestPasswordChanged);
                Ok(())
            }
            Op::DeleteGuest {} => self.delete_guest(),
            Op::AllowFirewall {} => self.allow_firewall(),
            Op::RemoveEverything {} => self.remove_everything(),
        }
    }
}

pub fn execute(request: Request, owner: &str) -> Reply {
    let mut session = Session { owner, known: request.known, reply: Reply::default(), tidied: false };
    for op in request.operations {
        if let Err(error) = session.run(op) {
            session.reply.error = Some(error);
            break;
        }
    }
    // Entries left by shares that switched themselves off are cleared while we have the rights.
    if !session.tidied {
        session.tidy(&[], false);
    }
    session.reply.warnings.dedup();
    session.reply
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_is_an_hour_or_the_next_midnight() {
        assert_eq!(expiry_time(Expiry::Never, 1000, 0), None);
        assert_eq!(expiry_time(Expiry::InOneHour, 1000, 0), Some(4600));
        assert_eq!(expiry_time(Expiry::EndOfDay, 1000, 86_000), Some(1400));
    }
}
