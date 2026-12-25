//! Turns what the person clicked into helper operations, and records the outcome.

use serde::{Deserialize, Serialize};

use crate::broker::{self, BrokerError};
use crate::elevated::guest::generate_password;
use crate::policy::check_share_name;
use crate::protocol::{Change, Expiry, Known, Level, Op, Request, Who, MAX_OPERATIONS};
use crate::store::{Ledger, Store};

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Action {
    Share { path: String, name: String, level: Level, who: Who, expiry: Expiry, create_guest: bool },
    Unshare { names: Vec<String> },
    ViewOnly { name: String },
    StopAll,
    CreateGuest,
    NewGuestPassword,
    DeleteGuest,
    AllowFirewall,
    RemoveEverything,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    pub cancelled: bool,
    pub error: Option<String>,
    pub warnings: Vec<String>,
}

/// The request for an action, and the new guest password if one is involved.
fn plan(action: Action, ledger: &Ledger) -> Result<(Request, Option<String>), String> {
    let mut password = None;
    let mut new_password = || -> Result<String, String> {
        let generated = generate_password()?;
        password = Some(generated.clone());
        Ok(generated)
    };
    let operations = match action {
        Action::Share { path, name, level, who, expiry, create_guest } => {
            // Say what is wrong with the name before asking Windows for permission.
            check_share_name(&name)?;
            let mut operations = Vec::new();
            if create_guest && who == Who::MeAndGuest {
                operations.push(Op::CreateGuest { password: new_password()? });
            }
            operations.push(Op::Share { path, name, level, who, expiry });
            operations
        }
        Action::Unshare { names } => names.into_iter().map(|name| Op::Unshare { name }).collect(),
        Action::ViewOnly { name } => vec![Op::ViewOnly { name }],
        Action::StopAll => vec![Op::StopAll {}],
        Action::CreateGuest => vec![Op::CreateGuest { password: new_password()? }],
        Action::NewGuestPassword => vec![Op::NewGuestPassword { password: new_password()? }],
        Action::DeleteGuest => vec![Op::DeleteGuest {}],
        Action::AllowFirewall => vec![Op::AllowFirewall {}],
        Action::RemoveEverything => vec![Op::RemoveEverything {}],
    };
    if operations.is_empty() || operations.len() > MAX_OPERATIONS {
        return Err("Too many shares to stop at once. Use Shared by me.".into());
    }
    let known = Known {
        folders: ledger.guest_folders(),
        guests: ledger.guest_sids(),
        firewall_rules: ledger.firewall_rules(),
    };
    Ok((Request { operations, known }, password))
}

/// Saves what the helper reports: the ledger, and the guest password it now has.
fn remember(store: &Store, changes: &[Change], password: Option<&str>) -> std::io::Result<()> {
    store.record(changes)?;
    for change in changes {
        match change {
            Change::GuestCreated { .. } | Change::GuestPasswordChanged => {
                if let Some(password) = password {
                    store.save_guest_password(password)?;
                }
            }
            Change::GuestDeleted => store.forget_guest_password()?,
            _ => {}
        }
    }
    Ok(())
}

pub fn perform(store: &Store, action: Action) -> Result<Outcome, String> {
    let ledger = store.ledger().map_err(|e| format!("Could not read Beacon's records: {e}"))?;
    let (request, password) = plan(action, &ledger)?;
    let reply = match broker::run(&request) {
        Ok(reply) => reply,
        Err(BrokerError::Cancelled) => return Ok(Outcome { cancelled: true, ..Default::default() }),
        Err(BrokerError::Failed(error)) => return Ok(Outcome { error: Some(error), ..Default::default() }),
    };
    let mut warnings = reply.warnings;
    if let Err(error) = remember(store, &reply.changes, password.as_deref()) {
        warnings.push(format!("The change was made, but Beacon could not save its record of it: {error}"));
    }
    Ok(Outcome { cancelled: false, error: reply.error, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    #[test]
    fn sharing_with_a_new_guest_is_one_prompt_with_two_operations() {
        let action = Action::Share {
            path: r"D:\x".into(),
            name: "x".into(),
            level: Level::View,
            who: Who::MeAndGuest,
            expiry: Expiry::Never,
            create_guest: true,
        };
        let (request, password) = plan(action, &Ledger::default()).unwrap();
        let operations = request.operations;
        assert!(matches!(&operations[0], Op::CreateGuest { password: p } if Some(p) == password.as_ref()));
        assert!(matches!(operations[1], Op::Share { .. }));
    }

    #[test]
    fn a_bad_name_is_refused_before_any_prompt() {
        let action = Action::Share {
            path: r"D:\x".into(),
            name: "a/b".into(),
            level: Level::View,
            who: Who::OnlyMe,
            expiry: Expiry::Never,
            create_guest: false,
        };
        assert!(plan(action, &Ledger::default()).is_err());
    }

    #[test]
    fn the_guest_password_follows_the_account() {
        let dir = TempDir::new("actions");
        let store = Store::open(dir.path()).unwrap();
        remember(&store, &[Change::GuestCreated { sid: "S-1-5-21-1-1001".into() }], Some("Example-Pass-12345")).unwrap();
        assert!(store.guest_password().unwrap().is_some());
        remember(&store, &[Change::GuestDeleted], None).unwrap();
        assert!(store.guest_password().unwrap().is_none());
    }
}
