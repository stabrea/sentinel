use crate::baseline::{ChangeType, DiffResult};

/// Output format for reports.
pub enum ReportFormat {
    Json,
    Html,
    Text,
}

/// Generate a report from a diff result.
pub fn generate_report(diff: &DiffResult, format: ReportFormat) -> String {
    match format {
        ReportFormat::Json => generate_json(diff),
        ReportFormat::Html => generate_html(diff),
        ReportFormat::Text => generate_text(diff),
    }
}

fn generate_json(diff: &DiffResult) -> String {
    serde_json::to_string_pretty(diff).unwrap_or_else(|e| format!("{{\"error\": \"{}\"}}", e))
}

fn generate_text(diff: &DiffResult) -> String {
    let mut out = String::new();

    out.push_str("=== Sentinel File Integrity Report ===\n\n");
    out.push_str(&format!("Baseline: {}\n", diff.baseline_time));
    out.push_str(&format!("Scanned:  {}\n\n", diff.scan_time));

    out.push_str("--- Summary ---\n");
    out.push_str(&format!("  Added:              {}\n", diff.added));
    out.push_str(&format!("  Deleted:            {}\n", diff.deleted));
    out.push_str(&format!("  Modified:           {}\n", diff.modified));
    out.push_str(&format!(
        "  Permission changes: {}\n",
        diff.permission_changes
    ));
    out.push_str(&format!("  Unchanged:          {}\n\n", diff.unchanged));

    if diff.changes.is_empty() {
        out.push_str("No changes detected. All files match baseline.\n");
    } else {
        out.push_str("--- Changes ---\n");
        for change in &diff.changes {
            out.push_str(&format!(
                "  [{}] {}\n    {}\n\n",
                change.change_type,
                change.path.display(),
                change.details
            ));
        }
    }

    let total = diff.added + diff.deleted + diff.modified + diff.permission_changes;
    if total > 0 {
        out.push_str(&format!(
            "ALERT: {} integrity violation(s) detected.\n",
            total
        ));
        out.push_str("Review changes and update baseline if authorized.\n");
    } else {
        out.push_str("PASS: File integrity verified.\n");
    }

    out
}

fn generate_html(diff: &DiffResult) -> String {
    let mut html = String::new();

    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    html.push_str("  <meta charset=\"UTF-8\">\n");
    html.push_str("  <title>Sentinel Integrity Report</title>\n");
    html.push_str("  <style>\n");
    html.push_str("    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace; margin: 2rem; background: #0d1117; color: #c9d1d9; }\n");
    html.push_str(
        "    h1 { color: #58a6ff; border-bottom: 1px solid #21262d; padding-bottom: 0.5rem; }\n",
    );
    html.push_str("    h2 { color: #8b949e; }\n");
    html.push_str("    .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin: 1rem 0; }\n");
    html.push_str("    .stat { background: #161b22; border: 1px solid #21262d; border-radius: 6px; padding: 1rem; text-align: center; }\n");
    html.push_str("    .stat .number { font-size: 2rem; font-weight: bold; }\n");
    html.push_str("    .stat .label { color: #8b949e; font-size: 0.875rem; }\n");
    html.push_str("    .added .number { color: #3fb950; }\n");
    html.push_str("    .deleted .number { color: #f85149; }\n");
    html.push_str("    .modified .number { color: #d29922; }\n");
    html.push_str("    .permission .number { color: #a371f7; }\n");
    html.push_str("    .unchanged .number { color: #8b949e; }\n");
    html.push_str("    table { width: 100%; border-collapse: collapse; margin: 1rem 0; }\n");
    html.push_str("    th, td { text-align: left; padding: 0.5rem 1rem; border-bottom: 1px solid #21262d; }\n");
    html.push_str("    th { background: #161b22; color: #8b949e; font-weight: 600; }\n");
    html.push_str("    .badge { padding: 0.2rem 0.6rem; border-radius: 12px; font-size: 0.75rem; font-weight: 600; }\n");
    html.push_str("    .badge-added { background: #0f5323; color: #3fb950; }\n");
    html.push_str("    .badge-deleted { background: #67060c; color: #f85149; }\n");
    html.push_str("    .badge-modified { background: #4b2900; color: #d29922; }\n");
    html.push_str("    .badge-permission { background: #2d1a4e; color: #a371f7; }\n");
    html.push_str("    .pass { color: #3fb950; font-size: 1.25rem; font-weight: bold; }\n");
    html.push_str("    .fail { color: #f85149; font-size: 1.25rem; font-weight: bold; }\n");
    html.push_str("    footer { margin-top: 2rem; color: #484f58; font-size: 0.875rem; border-top: 1px solid #21262d; padding-top: 1rem; }\n");
    html.push_str("  </style>\n</head>\n<body>\n");

    html.push_str("  <h1>Sentinel File Integrity Report</h1>\n");
    html.push_str(&format!(
        "  <p>Baseline: <code>{}</code> | Scan: <code>{}</code></p>\n",
        diff.baseline_time, diff.scan_time
    ));

    // Summary cards
    html.push_str("  <div class=\"summary\">\n");
    html.push_str(&format!(
        "    <div class=\"stat added\"><div class=\"number\">{}</div><div class=\"label\">Added</div></div>\n",
        diff.added
    ));
    html.push_str(&format!(
        "    <div class=\"stat deleted\"><div class=\"number\">{}</div><div class=\"label\">Deleted</div></div>\n",
        diff.deleted
    ));
    html.push_str(&format!(
        "    <div class=\"stat modified\"><div class=\"number\">{}</div><div class=\"label\">Modified</div></div>\n",
        diff.modified
    ));
    html.push_str(&format!(
        "    <div class=\"stat permission\"><div class=\"number\">{}</div><div class=\"label\">Permission Changes</div></div>\n",
        diff.permission_changes
    ));
    html.push_str(&format!(
        "    <div class=\"stat unchanged\"><div class=\"number\">{}</div><div class=\"label\">Unchanged</div></div>\n",
        diff.unchanged
    ));
    html.push_str("  </div>\n");

    // Changes table
    if !diff.changes.is_empty() {
        html.push_str("  <h2>Changes Detected</h2>\n");
        html.push_str("  <table>\n");
        html.push_str("    <thead><tr><th>Status</th><th>File</th><th>Details</th></tr></thead>\n");
        html.push_str("    <tbody>\n");
        for change in &diff.changes {
            let (badge_class, label) = match change.change_type {
                ChangeType::Added => ("badge-added", "ADDED"),
                ChangeType::Deleted => ("badge-deleted", "DELETED"),
                ChangeType::Modified => ("badge-modified", "MODIFIED"),
                ChangeType::PermissionChanged => ("badge-permission", "PERMS"),
            };
            html.push_str(&format!(
                "      <tr><td><span class=\"badge {}\">{}</span></td><td><code>{}</code></td><td>{}</td></tr>\n",
                badge_class, label, change.path.display(), change.details
            ));
        }
        html.push_str("    </tbody>\n  </table>\n");
    }

    // Verdict
    let total = diff.added + diff.deleted + diff.modified + diff.permission_changes;
    if total > 0 {
        html.push_str(&format!(
            "  <p class=\"fail\">ALERT: {} integrity violation(s) detected</p>\n",
            total
        ));
    } else {
        html.push_str("  <p class=\"pass\">PASS: File integrity verified</p>\n");
    }

    html.push_str("  <footer>Generated by Sentinel &mdash; File Integrity Monitoring for Compliance</footer>\n");
    html.push_str("</body>\n</html>\n");

    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::{Change, ChangeType, DiffResult};
    use std::path::PathBuf;

    fn sample_diff() -> DiffResult {
        DiffResult {
            changes: vec![
                Change {
                    path: PathBuf::from("config/app.yml"),
                    change_type: ChangeType::Modified,
                    details: "Content changed".to_string(),
                    old_entry: None,
                    new_entry: None,
                },
                Change {
                    path: PathBuf::from("tmp/debug.log"),
                    change_type: ChangeType::Added,
                    details: "New file (1024 bytes)".to_string(),
                    old_entry: None,
                    new_entry: None,
                },
            ],
            added: 1,
            deleted: 0,
            modified: 1,
            permission_changes: 0,
            unchanged: 10,
            baseline_time: "2024-01-01T00:00:00Z".to_string(),
            scan_time: "2024-01-02T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn test_text_report() {
        let report = generate_report(&sample_diff(), ReportFormat::Text);
        assert!(report.contains("Sentinel File Integrity Report"));
        assert!(report.contains("Added:              1"));
        assert!(report.contains("Modified:           1"));
        assert!(report.contains("[MODIFIED] config/app.yml"));
        assert!(report.contains("ALERT: 2 integrity violation"));
    }

    #[test]
    fn test_json_report() {
        let report = generate_report(&sample_diff(), ReportFormat::Json);
        let parsed: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(parsed["added"], 1);
        assert_eq!(parsed["modified"], 1);
    }

    #[test]
    fn test_html_report() {
        let report = generate_report(&sample_diff(), ReportFormat::Html);
        assert!(report.contains("<!DOCTYPE html>"));
        assert!(report.contains("Sentinel File Integrity Report"));
        assert!(report.contains("config/app.yml"));
        assert!(report.contains("ALERT"));
    }

    #[test]
    fn test_clean_report() {
        let clean = DiffResult {
            changes: vec![],
            added: 0,
            deleted: 0,
            modified: 0,
            permission_changes: 0,
            unchanged: 5,
            baseline_time: "2024-01-01T00:00:00Z".to_string(),
            scan_time: "2024-01-02T00:00:00Z".to_string(),
        };
        let report = generate_report(&clean, ReportFormat::Text);
        assert!(report.contains("PASS: File integrity verified"));
    }
}
