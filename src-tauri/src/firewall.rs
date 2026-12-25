//! The "File and Printer Sharing" rules for Private networks, one rule at a time.

use windows::core::Interface;
use windows::Win32::Foundation::VARIANT_BOOL;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NetFwPolicy2, NET_FW_ACTION_ALLOW, NET_FW_PROFILE2_PRIVATE, NET_FW_RULE_DIR_IN,
};
use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::{VARIANT, VT_DISPATCH};

use crate::winutil::init_com;

/// Resource id of the rule group (language independent).
const FILE_SHARING_GROUP: &str = "@FirewallAPI.dll,-28502";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Identifies the rule well enough to find it again.
    pub id: String,
    pub private_only: bool,
    pub enabled: bool,
    /// Allows other devices in on the file sharing port.
    pub serves_files: bool,
}

pub struct Live {
    pub rule: Rule,
    handle: INetFwRule,
}

impl Live {
    pub fn set_enabled(&self, enabled: bool) -> Result<(), String> {
        unsafe { self.handle.SetEnabled(VARIANT_BOOL::from(enabled)) }
            .map_err(|e| format!("Could not change a firewall rule: {}", e.message()))
    }
}

fn describe(handle: &INetFwRule) -> windows::core::Result<Option<Rule>> {
    unsafe {
        if handle.Grouping()? != FILE_SHARING_GROUP {
            return Ok(None);
        }
        let profiles = handle.Profiles()?;
        let direction = handle.Direction()?;
        let (protocol, ports) = (handle.Protocol()?, handle.LocalPorts().unwrap_or_default().to_string());
        let enabled = handle.Enabled()?.as_bool();
        Ok(Some(Rule {
            id: format!("{}|{}|{protocol}|{ports}", handle.Name()?, direction.0),
            private_only: profiles == NET_FW_PROFILE2_PRIVATE.0,
            enabled,
            serves_files: profiles & NET_FW_PROFILE2_PRIVATE.0 != 0
                && direction == NET_FW_RULE_DIR_IN
                && ports == "445"
                && handle.Action()? == NET_FW_ACTION_ALLOW,
        }))
    }
}

/// Every rule of the group. Reading needs no administrator rights.
pub fn rules() -> Result<Vec<Live>, String> {
    init_com();
    let read = || -> windows::core::Result<Vec<Live>> {
        unsafe {
            let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL)?;
            let list: IEnumVARIANT = policy.Rules()?._NewEnum()?.cast()?;
            let mut found = Vec::new();
            loop {
                let mut next = [VARIANT::default()];
                let mut fetched = 0;
                list.Next(&mut next, &mut fetched).ok()?;
                if fetched == 0 {
                    return Ok(found);
                }
                let value = &next[0].Anonymous.Anonymous;
                if value.vt != VT_DISPATCH {
                    continue;
                }
                let Some(dispatch) = value.Anonymous.pdispVal.as_ref() else { continue };
                let handle: INetFwRule = dispatch.cast()?;
                if let Some(rule) = describe(&handle)? {
                    found.push(Live { rule, handle });
                }
            }
        }
    };
    read().map_err(|e| format!("Could not read Windows Firewall: {}", e.message()))
}

/// Whether other devices on a Private network can reach this PC's shares.
pub fn file_sharing_allowed(rules: &[Rule]) -> bool {
    rules.iter().any(|r| r.serves_files && r.enabled)
}

/// Rules to switch on: Private-only ones that are off now.
pub fn should_enable(rule: &Rule) -> bool {
    rule.private_only && !rule.enabled
}

/// Rules to switch back off: exactly the ones recorded as switched on by Beacon.
pub fn should_disable(rule: &Rule, recorded: &[String]) -> bool {
    rule.private_only && rule.enabled && recorded.contains(&rule.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, private_only: bool, enabled: bool) -> Rule {
        Rule { id: id.into(), private_only, enabled, serves_files: false }
    }

    #[test]
    fn undo_restores_each_rules_earlier_state() {
        let before = [rule("was-on", true, true), rule("was-off", true, false), rule("public", false, false)];
        let changed: Vec<String> = before.iter().filter(|r| should_enable(r)).map(|r| r.id.clone()).collect();
        assert_eq!(changed, ["was-off"]);
        let after: Vec<Rule> = before.iter().map(|r| Rule { enabled: r.enabled || changed.contains(&r.id), ..r.clone() }).collect();
        let restored: Vec<Rule> = after
            .iter()
            .map(|r| Rule { enabled: r.enabled && !should_disable(r, &changed), ..r.clone() })
            .collect();
        assert_eq!(restored, before);
    }

    // Read-only look at the real firewall.
    #[test]
    fn the_sharing_rules_can_be_read_without_administrator_rights() {
        let found: Vec<Rule> = rules().unwrap().into_iter().map(|l| l.rule).collect();
        assert!(found.iter().any(|r| r.private_only));
        assert!(found.iter().any(|r| r.serves_files));
        // Undo finds rules by id, so no two Private-only rules may share one.
        let mut ids: Vec<&str> = found.iter().filter(|r| r.private_only).map(|r| r.id.as_str()).collect();
        let count = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), count);
    }
}
