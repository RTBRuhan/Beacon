//! A throw-away folder for tests.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub struct TempDir(PathBuf);

static COUNTER: AtomicU32 = AtomicU32::new(0);

impl TempDir {
    pub fn new(label: &str) -> Self {
        Self::under(&std::env::temp_dir(), label)
    }

    /// In the build folder, for rules that refuse anything under AppData (where %TEMP% is).
    pub fn in_build_folder(label: &str) -> Self {
        Self::under(&Path::new(env!("CARGO_MANIFEST_DIR")).join("target"), label)
    }

    fn under(base: &Path, label: &str) -> Self {
        let number = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("beacon-test-{label}-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    pub fn folder(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::create_dir(&path).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // Leftovers in the temp folder are harmless.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A directory junction; needs no special rights.
pub fn junction(link: &Path, target: &Path) {
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .args([link, target])
        .output()
        .unwrap();
    assert!(made.status.success(), "mklink failed");
}
