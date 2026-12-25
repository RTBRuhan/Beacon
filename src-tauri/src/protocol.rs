//! The messages between the normal window and the elevated helper, and the ledger entries.
//! The helper accepts only these operations and checks every field again.

use serde::{Deserialize, Serialize};

/// Largest request or reply that will be read from the pipe.
pub const MAX_MESSAGE: usize = 256 * 1024;
pub const MAX_OPERATIONS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Level {
    View,
    Edit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Who {
    OnlyMe,
    MeAndGuest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Expiry {
    Never,
    InOneHour,
    EndOfDay,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum Op {
    Share { path: String, name: String, level: Level, who: Who, expiry: Expiry },
    Unshare { name: String },
    ViewOnly { name: String },
    StopAll {},
    CreateGuest { password: String },
    NewGuestPassword { password: String },
    DeleteGuest {},
    AllowFirewall {},
    RemoveEverything {},
}

/// What the window's records say Beacon changed earlier. Used only to clean up: folder
/// entries are only lowered or removed, and only Beacon's own guest (or a deleted former one).
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Known {
    pub folders: Vec<String>,
    pub guests: Vec<String>,
    pub firewall_rules: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub operations: Vec<Op>,
    #[serde(default)]
    pub known: Known,
}

/// One thing that was changed on this PC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Change {
    Shared { name: String, path: String, expires: Option<u64> },
    Unshared { name: String, path: String, previous_permissions: String },
    MadeViewOnly { name: String, previous_permissions: String },
    FolderAccessAdded { path: String },
    FolderAccessRemoved { path: String },
    TaskCreated { task: String },
    GuestCreated { sid: String },
    GuestPasswordChanged,
    GuestDeleted,
    /// The rules that were off and are now on.
    FirewallAllowed { rules: Vec<String> },
    FirewallReverted,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Reply {
    pub changes: Vec<Change>,
    /// Set when an operation failed; later operations were not attempted.
    pub error: Option<String>,
    /// Things that went wrong without stopping the operation.
    pub warnings: Vec<String>,
}

pub fn parse_request(bytes: &[u8]) -> Result<Request, String> {
    if bytes.len() > MAX_MESSAGE {
        return Err("The request is too large.".into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|_| "The request was not understood.".to_string())?;
    if request.operations.is_empty() || request.operations.len() > MAX_OPERATIONS {
        return Err("The request has an unexpected number of operations.".into());
    }
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_a_share_request() {
        let text = br#"{"operations":[{"op":"share","path":"D:\\x","name":"x","level":"view","who":"onlyMe","expiry":"never"}]}"#;
        assert!(matches!(parse_request(text).unwrap().operations[0], Op::Share { level: Level::View, .. }));
    }

    #[test]
    fn refuses_anything_outside_the_closed_list() {
        for bad in [
            r#"{"operations":[]}"#,
            r#"{"operations":[{"op":"runCommand","command":"x"}]}"#,
            r#"{"operations":[{"op":"unshare","name":"x","force":true}]}"#,
            r#"{"operations":[{"op":"share","path":"D:\\x","name":"x","level":"full","who":"onlyMe","expiry":"never"}]}"#,
            r#"{"operations":[{"op":"share","path":"D:\\x","name":"x","level":"view","who":"everyone","expiry":"never"}]}"#,
            r#"{"operations":[{"op":"unshare","name":"x"}],"ownerSid":"S-1-1-0"}"#,
        ] {
            assert!(parse_request(bad.as_bytes()).is_err(), "{bad}");
        }
        let many = format!(r#"{{"operations":[{}]}}"#, [r#"{"op":"allowFirewall"}"#; MAX_OPERATIONS + 1].join(","));
        assert!(parse_request(many.as_bytes()).is_err());
    }
}
