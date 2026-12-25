//! Which shares reach a folder, and which would be broken by moving or deleting one.

use std::path::Path;

use serde::Serialize;

use crate::paths::{is_within, real_path};

#[derive(Debug, Clone, Serialize)]
pub struct Badge {
    pub name: String,
    pub level: &'static str,
    /// The share is of a folder above, not of this folder itself.
    pub inherited: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Affected {
    pub name: String,
    pub path: String,
}

/// A share with both the path it was made with and where that really leads.
pub struct Shared {
    pub name: String,
    pub level: &'static str,
    pub paths: Vec<String>,
}

impl Shared {
    pub fn new(name: String, level: &'static str, path: String) -> Self {
        let real = real_path(Path::new(&path)).map(|p| p.to_string_lossy().into_owned());
        let paths = std::iter::once(path).chain(real).collect();
        Shared { name, level, paths }
    }
}

/// Every share through which `folder` can be seen. `forms` are the folder's written and real paths.
pub fn covering(shares: &[Shared], forms: &[&str]) -> Vec<Badge> {
    shares
        .iter()
        .filter_map(|share| {
            let holds = |folder: &&str| share.paths.iter().any(|p| is_within(folder, p));
            if !forms.iter().any(holds) {
                return None;
            }
            let own = forms.iter().any(|f| share.paths.iter().any(|p| is_within(f, p) && is_within(p, f)));
            Some(Badge { name: share.name.clone(), level: share.level, inherited: !own })
        })
        .collect()
}

/// Shares of these folders, or of anything inside them.
pub fn inside(shares: &[Shared], forms: &[String]) -> Vec<Affected> {
    shares
        .iter()
        .filter(|share| share.paths.iter().any(|p| forms.iter().any(|f| is_within(p, f))))
        .map(|share| Affected { name: share.name.clone(), path: share.paths[0].clone() })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared(name: &str, level: &'static str, path: &str) -> Shared {
        Shared { name: name.into(), level, paths: vec![path.into()] }
    }

    #[test]
    fn a_folder_inside_a_share_is_reported_as_shared() {
        let shares = [
            shared("Seeds", "Full control", r"D:\Seeds"),
            shared("Look", "View only", r"D:\Seeds\a\"),
            shared("All", "Can edit", r"E:\"),
        ];
        let found = covering(&shares, &[r"d:\seeds\A"]);
        assert_eq!(found.len(), 2);
        assert!(found[0].inherited && !found[1].inherited);
        assert!(covering(&shares, &[r"D:\Seeds2"]).is_empty());
        assert!(covering(&shares, &[r"E:\x\y"])[0].inherited);
    }

    #[test]
    fn moving_a_folder_reports_shares_of_it_and_inside_it() {
        let shares = [shared("A", "View only", r"D:\top\a"), shared("B", "View only", r"D:\other")];
        let names = |folder: &str| inside(&shares, &[folder.to_string()]).into_iter().map(|a| a.name).collect::<Vec<_>>();
        assert_eq!(names(r"D:\top"), ["A"]);
        assert_eq!(names(r"D:\top\a"), ["A"]);
        assert!(names(r"D:\top\a\file.txt").is_empty());
    }
}
