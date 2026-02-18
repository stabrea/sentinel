use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

use crate::ignore::IgnoreRules;

/// Hash algorithm selection.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum HashAlgorithm {
    #[serde(rename = "sha256")]
    Sha256,
    #[serde(rename = "blake3")]
    Blake3,
}

impl std::fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HashAlgorithm::Sha256 => write!(f, "sha256"),
            HashAlgorithm::Blake3 => write!(f, "blake3"),
        }
    }
}

/// Metadata for a single scanned file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileEntry {
    pub path: PathBuf,
    pub hash: String,
    pub size: u64,
    pub permissions: u32,
    pub modified: String,
    pub algorithm: HashAlgorithm,
}

/// Result of scanning a directory tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub entries: BTreeMap<PathBuf, FileEntry>,
    pub scanned_at: String,
    pub root: PathBuf,
    pub algorithm: HashAlgorithm,
    pub total_files: usize,
    pub total_bytes: u64,
}

/// Compute the hash of a file using the selected algorithm.
pub fn hash_file(path: &Path, algorithm: HashAlgorithm) -> Result<String, String> {
    let data = fs::read(path).map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;

    Ok(match algorithm {
        HashAlgorithm::Sha256 => {
            let mut hasher = Sha256::new();
            hasher.update(&data);
            format!("{:x}", hasher.finalize())
        }
        HashAlgorithm::Blake3 => {
            let hash = blake3::hash(&data);
            hash.to_hex().to_string()
        }
    })
}

/// Scan a directory and return metadata for all files.
pub fn scan_directory(
    root: &Path,
    algorithm: HashAlgorithm,
    ignore_rules: &IgnoreRules,
) -> Result<ScanResult, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("Cannot resolve path {}: {}", root.display(), e))?;

    let mut entries = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    for entry in WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path().to_path_buf();

        // Skip the .sentinel directory itself
        if path
            .strip_prefix(&root)
            .map(|p| {
                p.components()
                    .next()
                    .map(|c| c.as_os_str() == ".sentinel")
                    .unwrap_or(false)
            })
            .unwrap_or(false)
        {
            continue;
        }

        // Skip ignored paths
        if ignore_rules.is_ignored(&path, &root) {
            continue;
        }

        if !entry.file_type().is_file() {
            continue;
        }

        let metadata = fs::metadata(&path)
            .map_err(|e| format!("Cannot read metadata for {}: {}", path.display(), e))?;

        let hash = hash_file(&path, algorithm)?;
        let permissions = metadata.permissions().mode();
        let size = metadata.len();
        let modified = metadata
            .modified()
            .map(|t| {
                let datetime: chrono::DateTime<chrono::Utc> = t.into();
                datetime.to_rfc3339()
            })
            .unwrap_or_else(|_| "unknown".to_string());

        let relative = path.strip_prefix(&root).unwrap_or(&path).to_path_buf();
        total_bytes += size;

        entries.insert(
            relative.clone(),
            FileEntry {
                path: relative,
                hash,
                size,
                permissions,
                modified,
                algorithm,
            },
        );
    }

    let total_files = entries.len();

    Ok(ScanResult {
        entries,
        scanned_at: chrono::Utc::now().to_rfc3339(),
        root,
        algorithm,
        total_files,
        total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn unique_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "sentinel_test_{}_{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup_test_dir(name: &str) -> PathBuf {
        let dir = unique_test_dir(name);
        fs::write(dir.join("file1.txt"), "hello world").unwrap();
        fs::write(dir.join("file2.txt"), "goodbye world").unwrap();
        fs::create_dir_all(dir.join("subdir")).unwrap();
        fs::write(dir.join("subdir/nested.txt"), "nested content").unwrap();
        dir
    }

    #[test]
    fn test_hash_sha256() {
        let dir = setup_test_dir("hash_sha256");
        let hash = hash_file(&dir.join("file1.txt"), HashAlgorithm::Sha256).unwrap();
        assert_eq!(
            hash,
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_hash_blake3() {
        let dir = setup_test_dir("hash_blake3");
        let hash = hash_file(&dir.join("file1.txt"), HashAlgorithm::Blake3).unwrap();
        assert!(!hash.is_empty());
        assert_eq!(hash.len(), 64);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_scan_directory() {
        let dir = setup_test_dir("scan_dir");
        let rules = IgnoreRules::load(&dir);
        let result = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        assert_eq!(result.total_files, 3);
        assert!(result.entries.contains_key(Path::new("file1.txt")));
        assert!(result.entries.contains_key(Path::new("file2.txt")));
        assert!(result.entries.contains_key(Path::new("subdir/nested.txt")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_scan_with_ignore() {
        let dir = setup_test_dir("scan_ignore");
        fs::write(dir.join(".sentinelignore"), "*.txt\n!file1.txt\n").unwrap();

        let rules = IgnoreRules::load(&dir);
        let result = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();

        assert!(result.entries.contains_key(Path::new("file1.txt")));
        assert!(!result.entries.contains_key(Path::new("file2.txt")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_file_permissions_captured() {
        let dir = setup_test_dir("file_perms");
        let file = dir.join("file1.txt");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

        let rules = IgnoreRules::load(&dir);
        let result = scan_directory(&dir, HashAlgorithm::Sha256, &rules).unwrap();
        let entry = result.entries.get(Path::new("file1.txt")).unwrap();

        assert_eq!(entry.permissions & 0o777, 0o644);

        let _ = fs::remove_dir_all(&dir);
    }
}
