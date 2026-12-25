//! Pure safety rules. No Windows calls here: callers pass resolved paths and parsed permissions.

use std::path::{Path, PathBuf};

/// Locations that decide what may be shared.
#[derive(Debug, Clone)]
pub struct Env {
    pub windows: PathBuf,
    pub program_files: Vec<PathBuf>,
    pub program_data: PathBuf,
    pub users_root: PathBuf,
    pub app_dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NotALocalFolder,
    WholeDrive,
    System,
    UsersFolder,
    AppData,
    Beacon,
}

impl Refusal {
    pub fn explanation(self) -> &'static str {
        match self {
            Refusal::NotALocalFolder => "Only folders on this PC's own drives can be shared.",
            Refusal::WholeDrive => "Sharing a whole drive would expose everything on it. Pick a folder inside it.",
            Refusal::System => "This folder belongs to Windows or your installed programs (or contains them).",
            Refusal::UsersFolder => "This holds a whole user account, including passwords and private app data. Pick a folder inside it, such as Documents or Pictures.",
            Refusal::AppData => "AppData holds saved passwords and private app settings.",
            Refusal::Beacon => "This folder holds Beacon itself. Someone with access could tamper with it.",
        }
    }
}

/// Lower-cased path parts after the drive, or `None` if not a plain `X:\...` path.
fn parts(path: &str) -> Option<(char, Vec<String>)> {
    let mut chars = path.chars();
    let drive = chars.next().filter(char::is_ascii_alphabetic)?;
    if chars.next() != Some(':') {
        return None;
    }
    let rest = chars.as_str();
    if !(rest.is_empty() || rest.starts_with(['\\', '/'])) {
        return None;
    }
    let mut out = Vec::new();
    for part in rest.split(['\\', '/']).filter(|p| !p.is_empty()) {
        if part == "." || part == ".." || part.contains(':') {
            return None;
        }
        // Windows ignores trailing dots and spaces, so "Windows." is "Windows".
        let name = part.trim_end_matches(['.', ' ']);
        if name.is_empty() {
            return None;
        }
        out.push(name.to_lowercase());
    }
    Some((drive.to_ascii_lowercase(), out))
}

type Parts = (char, Vec<String>);

fn inside_or_same(path: &Parts, base: &Parts) -> bool {
    path.0 == base.0 && path.1.starts_with(&base.1)
}

fn env_parts(path: &Path) -> Option<Parts> {
    parts(&path.to_string_lossy())
}

/// Whether a folder may be shared. `path` must already be fully resolved (links followed).
pub fn check_share_path(path: &Path, env: &Env) -> Result<(), Refusal> {
    let target = path.to_str().and_then(parts).ok_or(Refusal::NotALocalFolder)?;
    if target.1.is_empty() {
        return Err(Refusal::WholeDrive);
    }
    let first = target.1[0].as_str();
    if matches!(first, "$recycle.bin" | "system volume information" | "recovery") {
        return Err(Refusal::System);
    }
    if target.1.iter().any(|p| p == "appdata") {
        return Err(Refusal::AppData);
    }

    let system = [&env.windows, &env.program_data].into_iter().chain(&env.program_files);
    for base in system.filter_map(|p| env_parts(p)) {
        if inside_or_same(&target, &base) || inside_or_same(&base, &target) {
            return Err(Refusal::System);
        }
    }

    if let Some(users) = env_parts(&env.users_root) {
        let is_profile_root = inside_or_same(&target, &users) && target.1.len() <= users.1.len() + 1;
        if is_profile_root || inside_or_same(&users, &target) {
            return Err(Refusal::UsersFolder);
        }
    }

    if let Some(app) = env_parts(&env.app_dir) {
        if inside_or_same(&target, &app) || inside_or_same(&app, &target) {
            return Err(Refusal::Beacon);
        }
    }
    Ok(())
}

pub const MAX_SHARE_NAME: usize = 80;
const FORBIDDEN_NAME_CHARS: &str = "\"\\/[]:|<>+=;,*?%$";

fn name_char_ok(c: char) -> bool {
    !c.is_control() && !FORBIDDEN_NAME_CHARS.contains(c)
}

/// Share names also end up in a scheduled task's command line, so the allowed set is strict.
pub fn check_share_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("Give the share a name.");
    }
    if name.chars().count() > MAX_SHARE_NAME {
        return Err("The name is too long (80 characters at most).");
    }
    if name.trim() != name {
        return Err("The name cannot start or end with a space.");
    }
    if !name.chars().all(name_char_ok) {
        return Err("The name cannot contain any of these: \" \\ / [ ] : | < > + = ; , * ? % $");
    }
    Ok(())
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect::<String>().trim().to_string()
}

pub fn suggest_share_name(folder_name: &str, existing: &[String]) -> String {
    let cleaned: String = folder_name.chars().filter(|&c| name_char_ok(c)).collect();
    let mut base = truncate_chars(cleaned.trim(), MAX_SHARE_NAME);
    if base.is_empty() {
        base = "Shared folder".to_string();
    }
    let taken = |n: &str| existing.iter().any(|e| e.to_lowercase() == n.to_lowercase());
    let mut candidate = base.clone();
    let mut number = 2;
    while taken(&candidate) {
        let suffix = format!(" ({number})");
        candidate = truncate_chars(&base, MAX_SHARE_NAME - suffix.len()) + &suffix;
        number += 1;
    }
    candidate
}

/// The first free name: "a.txt", "a (2).txt", "a (3).txt"...
pub fn unique_copy_name(name: &str, is_dir: bool, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_string();
    }
    let split = match name.rfind('.') {
        Some(dot) if dot > 0 && !is_dir => dot,
        _ => name.len(),
    };
    let (stem, extension) = name.split_at(split);
    let mut number = 2u32;
    loop {
        let candidate = format!("{stem} ({number}){extension}");
        if !taken(&candidate) {
            return candidate;
        }
        number += 1;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    Read,
    Change,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub sid: String,
    pub access: Access,
    pub allow: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Risk {
    High,
    Medium,
    Ok,
}

/// Everyone, Anonymous, Network, Authenticated Users, Users, the Guests group and the built-in
/// Guest account.
pub fn is_broad_sid(sid: &str) -> bool {
    matches!(sid, "S-1-1-0" | "S-1-5-7" | "S-1-5-2" | "S-1-5-11" | "S-1-5-32-545" | "S-1-5-32-546")
        || (sid.starts_with("S-1-5-21-") && sid.ends_with("-501"))
}

/// Whether any signed-in account, the Beacon guest included, is let in by this entry.
pub fn guest_can_use(aces: &[Ace]) -> bool {
    aces.iter().any(|a| a.allow && matches!(a.sid.as_str(), "S-1-1-0" | "S-1-5-2" | "S-1-5-11" | "S-1-5-32-545"))
}

pub fn risk_of_share(aces: &[Ace]) -> Risk {
    let strongest = aces
        .iter()
        .filter(|a| a.allow && is_broad_sid(&a.sid))
        .map(|a| a.access)
        .max();
    match strongest {
        Some(Access::Read) => Risk::Medium,
        Some(_) => Risk::High,
        None => Risk::Ok,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(app_dir: &str) -> Env {
        Env {
            windows: r"C:\Windows".into(),
            program_files: vec![r"C:\Program Files".into()],
            program_data: r"C:\ProgramData".into(),
            users_root: r"C:\Users".into(),
            app_dir: app_dir.into(),
        }
    }

    #[test]
    fn explains_why_a_folder_is_refused() {
        let env = env(r"D:\Apps\Beacon");
        let why = |p: &str| check_share_path(Path::new(p), &env).unwrap_err();
        assert_eq!(why(r"E:\"), Refusal::WholeDrive);
        assert_eq!(why(r"C:\Users\Public"), Refusal::UsersFolder);
        assert_eq!(why(r"D:\Apps"), Refusal::Beacon);
        assert_eq!(why(r"C:\x:stream"), Refusal::NotALocalFolder);
    }

    #[test]
    fn groups_that_include_any_account_count_as_open() {
        for sid in ["S-1-1-0", "S-1-5-11", "S-1-5-32-545"] {
            let aces = [Ace { sid: sid.into(), access: Access::Read, allow: true }];
            assert_eq!(risk_of_share(&aces), Risk::Medium, "{sid}");
            assert!(guest_can_use(&aces), "{sid}");
        }
        let admins = [Ace { sid: "S-1-5-32-544".into(), access: Access::Full, allow: true }];
        assert!(!guest_can_use(&admins));
    }

    #[test]
    fn long_suggestions_stay_unique_and_valid() {
        let long = "n".repeat(MAX_SHARE_NAME);
        let next = suggest_share_name(&long, std::slice::from_ref(&long));
        assert_ne!(next, long);
        assert!(check_share_name(&next).is_ok());
    }
}
