use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::scanner::{FileEntry, ScanResult};

const BASELINE_DIR: &str = ".sentinel";
const BASELINE_FILE: &str = "baseline.json";

/// Types of changes detected between scans.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ChangeType {
    Added,
    Deleted,
    Modified,
    PermissionChanged,
}

impl std::fmt::Display for ChangeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChangeType::Added => write!(f, "ADDED"),
            ChangeType::Deleted => write!(f, "DELETED"),
            ChangeType::Modified => write!(f, "MODIFIED"),
            ChangeType::PermissionChanged => write!(f, "PERMISSION_CHANGED"),
        }
    }
}

/// A single detected change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub path: PathBuf,
    pub change_type: ChangeType,
    pub details: String,
    pub old_entry: Option<FileEntry>,
    pub new_entry: Option<FileEntry>,
}

/// Summary of all changes between baseline and current scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffResult {
    pub changes: Vec<Change>,
    pub added: usize,
    pub deleted: usize,
    pub modified: usize,
    pub permission_changes: usize,
    pub unchanged: usize,
    pub baseline_time: String,
    pub scan_time: String,
}

/// Initialize the .sentinel directory and save an initial baseline.
pub fn init_baseline(scan: &ScanResult) -> Result<PathBuf, String> {
    let sentinel_dir = scan.root.join(BASELINE_DIR);
    fs::create_dir_all(&sentinel_dir)
        .map_err(|e| format!("Failed to create {}: {}", sentinel_dir.display(), e))?;

    save_baseline(scan)?;

    Ok(sentinel_dir)
}

/// Save a scan result as the current baseline.
pub fn save_baseline(scan: &ScanResult) -> Result<(), String> {
    let baseline_path = scan.root.join(BASELINE_DIR).join(BASELINE_FILE);
    let json = serde_json::to_string_pretty(scan)
        .map_err(|e| format!("Failed to serialize baseline: {}", e))?;
    fs::write(&baseline_path, json).map_err(|e| format!("Failed to write baseline: {}", e))?;
    Ok(())
}

/// Load the stored baseline from disk.
pub fn load_baseline(root: &Path) -> Result<ScanResult, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("Cannot resolve path: {}", e))?;
    let baseline_path = root.join(BASELINE_DIR).join(BASELINE_FILE);
    if !baseline_path.exists() {
        return Err(format!(
            "No baseline found. Run `sentinel init` first in {}",
            root.display()
        ));
    }
    let data = fs::read_to_string(&baseline_path)
        .map_err(|e| format!("Failed to read baseline: {}", e))?;
    let scan: ScanResult =
        serde_json::from_str(&data).map_err(|e| format!("Failed to parse baseline: {}", e))?;
    Ok(scan)
}

/// Compare a new scan against the stored baseline.
pub fn diff(baseline: &ScanResult, current: &ScanResult) -> DiffResult {
    let mut changes = Vec::new();
    let mut added = 0;
    let mut deleted = 0;
    let mut modified = 0;
    let mut permission_changes = 0;
    let mut unchanged = 0;

    // Check for modifications and deletions
    for (path, old_entry) in &baseline.entries {
        match current.entries.get(path) {
            None => {
                deleted += 1;
                changes.push(Change {
                    path: path.clone(),
                    change_type: ChangeType::Deleted,
                    details: format!("File removed (was {} bytes)", old_entry.size),
                    old_entry: Some(old_entry.clone()),
                    new_entry: None,
                });
            }
            Some(new_entry) => {
                if old_entry.hash != new_entry.hash {
                    modified += 1;
                    changes.push(Change {
                        path: path.clone(),
                        change_type: ChangeType::Modified,
                        details: format!(
                            "Content changed: {} -> {} ({} -> {} bytes)",
                            &old_entry.hash[..12],
                            &new_entry.hash[..12],
                            old_entry.size,
                            new_entry.size
                        ),
                        old_entry: Some(old_entry.clone()),
                        new_entry: Some(new_entry.clone()),
                    });
                } else if old_entry.permissions != new_entry.permissions {
                    permission_changes += 1;
                    changes.push(Change {
                        path: path.clone(),
                        change_type: ChangeType::PermissionChanged,
                        details: format!(
                            "Permissions changed: {:o} -> {:o}",
                            old_entry.permissions, new_entry.permissions
                        ),
                        old_entry: Some(old_entry.clone()),
                        new_entry: Some(new_entry.clone()),
                    });
                } else {
                    unchanged += 1;
                }
            }
        }
    }

    // Check for additions
    for (path, new_entry) in &current.entries {
        if !baseline.entries.contains_key(path) {
            added += 1;
            changes.push(Change {
                path: path.clone(),
                change_type: ChangeType::Added,
                details: format!("New file ({} bytes)", new_entry.size),
                old_entry: None,
                new_entry: Some(new_entry.clone()),
            });
        }
    }

    // Sort changes by path for consistent output
    changes.sort_by(|a, b| a.path.cmp(&b.path));

    DiffResult {
        changes,
        added,
        deleted,
        modified,
        permission_changes,
        unchanged,
        baseline_time: baseline.scanned_at.clone(),
        scan_time: current.scanned_at.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ignore::IgnoreRules;
    use crate::scanner::{scan_directory, HashAlgorithm};

    fn unique_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "sentinel_bl_{}_{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.txt"), "key=value").unwrap();
        fs::write(dir.join("data.bin"), vec![0u8; 100]).unwrap();
        dir
    }

    #[test]
    fn test_init_and_load_baseline() {
        let dir = unique_test_dir("init_load");
        let rules = IgnoreRules::load(&dir);
        let scan = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        init_baseline(&scan).unwrap();
        assert!(dir.join(".sentinel/baseline.json").exists());

        let loaded = load_baseline(&dir).unwrap();
        assert_eq!(loaded.total_files, scan.total_files);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_diff_no_changes() {
        let dir = unique_test_dir("no_changes");
        let rules = IgnoreRules::load(&dir);
        let scan1 = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();
        let scan2 = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        let result = diff(&scan1, &scan2);
        assert_eq!(result.added, 0);
        assert_eq!(result.deleted, 0);
        assert_eq!(result.modified, 0);
        assert_eq!(result.unchanged, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_diff_detects_addition() {
        let dir = unique_test_dir("addition");
        let rules = IgnoreRules::load(&dir);
        let scan1 = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        fs::write(dir.join("new_file.txt"), "new content").unwrap();
        let scan2 = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        let result = diff(&scan1, &scan2);
        assert_eq!(result.added, 1);
        assert!(result
            .changes
            .iter()
            .any(|c| c.change_type == ChangeType::Added));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_diff_detects_deletion() {
        let dir = unique_test_dir("deletion");
        let rules = IgnoreRules::load(&dir);
        let scan1 = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        fs::remove_file(dir.join("data.bin")).unwrap();
        let scan2 = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        let result = diff(&scan1, &scan2);
        assert_eq!(result.deleted, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_diff_detects_modification() {
        let dir = unique_test_dir("modification");
        let rules = IgnoreRules::load(&dir);
        let scan1 = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        fs::write(dir.join("config.txt"), "key=new_value").unwrap();
        let scan2 = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        let result = diff(&scan1, &scan2);
        assert_eq!(result.modified, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_diff_detects_permission_change() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_test_dir("perms");
        let rules = IgnoreRules::load(&dir);
        let scan1 = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        fs::set_permissions(dir.join("config.txt"), fs::Permissions::from_mode(0o755)).unwrap();
        let scan2 = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        let result = diff(&scan1, &scan2);
        assert_eq!(result.permission_changes, 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
