use std::fs;
use std::path::Path;

/// Patterns loaded from a .sentinelignore file.
#[derive(Debug, Clone)]
pub struct IgnoreRules {
    patterns: Vec<IgnorePattern>,
}

#[derive(Debug, Clone)]
struct IgnorePattern {
    pattern: String,
    is_negation: bool,
    is_directory: bool,
}

impl IgnoreRules {
    /// Load ignore rules from a .sentinelignore file in the given directory.
    /// Returns empty rules if the file doesn't exist.
    pub fn load(dir: &Path) -> Self {
        let ignore_path = dir.join(".sentinelignore");
        let patterns = if ignore_path.exists() {
            fs::read_to_string(&ignore_path)
                .unwrap_or_default()
                .lines()
                .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
                .map(|line| {
                    let trimmed = line.trim();
                    let is_negation = trimmed.starts_with('!');
                    let pattern_str = if is_negation { &trimmed[1..] } else { trimmed };
                    let is_directory = pattern_str.ends_with('/');
                    let clean = if is_directory {
                        pattern_str.trim_end_matches('/').to_string()
                    } else {
                        pattern_str.to_string()
                    };
                    IgnorePattern {
                        pattern: clean,
                        is_negation,
                        is_directory,
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        Self { patterns }
    }

    /// Check if a path should be ignored.
    pub fn is_ignored(&self, path: &Path, base_dir: &Path) -> bool {
        let relative = path.strip_prefix(base_dir).unwrap_or(path);
        let relative_str = relative.to_string_lossy();
        let is_dir = path.is_dir();

        let mut ignored = false;

        for pattern in &self.patterns {
            if pattern.is_directory && !is_dir {
                continue;
            }

            if matches_glob(&pattern.pattern, &relative_str) {
                ignored = !pattern.is_negation;
            }
        }

        ignored
    }

    /// Return true if no rules are loaded.
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

/// Simple glob matching supporting * and ** patterns.
fn matches_glob(pattern: &str, path: &str) -> bool {
    let path_parts: Vec<&str> = path.split('/').collect();
    let pattern_parts: Vec<&str> = pattern.split('/').collect();

    // Simple single-component pattern matches any path component or filename
    if pattern_parts.len() == 1 {
        let pat = pattern_parts[0];
        return path_parts.iter().any(|part| match_segment(pat, part));
    }

    // Multi-component pattern: match from the end
    match_path_segments(&pattern_parts, &path_parts)
}

fn match_path_segments(pattern: &[&str], path: &[&str]) -> bool {
    if pattern.is_empty() {
        return true;
    }
    if path.is_empty() {
        return pattern.iter().all(|p| *p == "**");
    }

    if pattern[0] == "**" {
        // ** matches zero or more directories
        for i in 0..=path.len() {
            if match_path_segments(&pattern[1..], &path[i..]) {
                return true;
            }
        }
        return false;
    }

    if match_segment(pattern[0], path[0]) {
        return match_path_segments(&pattern[1..], &path[1..]);
    }

    false
}

fn match_segment(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }

    // Handle patterns like *.ext or prefix*
    if let Some(idx) = pattern.find('*') {
        let prefix = &pattern[..idx];
        let suffix = &pattern[idx + 1..];
        return text.starts_with(prefix)
            && text.ends_with(suffix)
            && text.len() >= prefix.len() + suffix.len();
    }

    // Handle patterns like .hidden (match if text starts with pattern)
    if pattern.starts_with('.') && text == pattern {
        return true;
    }

    pattern == text
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_empty_rules() {
        let rules = IgnoreRules {
            patterns: Vec::new(),
        };
        assert!(!rules.is_ignored(Path::new("/tmp/test.txt"), Path::new("/tmp")));
        assert!(rules.is_empty());
    }

    #[test]
    fn test_glob_matching() {
        assert!(matches_glob("*.log", "error.log"));
        assert!(matches_glob("*.log", "subdir/error.log"));
        assert!(!matches_glob("*.log", "error.txt"));
        assert!(matches_glob("temp", "temp"));
        assert!(matches_glob("temp", "subdir/temp"));
    }

    #[test]
    fn test_double_star() {
        assert!(matches_glob("**/logs", "build/logs"));
        assert!(matches_glob("**/logs", "a/b/c/logs"));
    }

    #[test]
    fn test_load_sentinelignore() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("sentinel_test_ignore_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(".sentinelignore"),
            "# Comment\n*.log\ntmp/\n!important.log\n",
        )
        .unwrap();

        let rules = IgnoreRules::load(&dir);
        assert!(!rules.is_empty());

        // *.log should match
        assert!(rules.is_ignored(&dir.join("test.log"), &dir));
        // .txt should not match
        assert!(!rules.is_ignored(&dir.join("test.txt"), &dir));
        // important.log is negated
        assert!(!rules.is_ignored(&dir.join("important.log"), &dir));

        let _ = fs::remove_dir_all(&dir);
    }
}
