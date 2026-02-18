mod baseline;
mod ignore;
mod report;
mod scanner;

use clap::{Parser, Subcommand};
use colored::*;
use std::path::{Path, PathBuf};
use std::process;

use baseline::{diff, init_baseline, load_baseline, save_baseline};
use ignore::IgnoreRules;
use report::{generate_report, ReportFormat};
use scanner::{scan_directory, HashAlgorithm};

#[derive(Parser)]
#[command(
    name = "sentinel",
    version,
    about = "File integrity monitoring for financial compliance",
    long_about = "Sentinel monitors directories for unauthorized file changes.\n\
                  Designed for SOX, PCI-DSS, and HIPAA compliance requirements.\n\
                  Tracks file hashes, permissions, and generates audit reports."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize monitoring for a directory (creates baseline)
    Init {
        /// Directory to monitor
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Hash algorithm to use
        #[arg(long, default_value = "sha256", value_parser = parse_algorithm)]
        algorithm: HashAlgorithm,
    },

    /// Scan directory and compare against baseline
    Scan {
        /// Directory to scan
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Update baseline after scan
        #[arg(long)]
        update: bool,
    },

    /// Generate a compliance report
    Report {
        /// Directory to report on
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Report format
        #[arg(long, default_value = "text", value_parser = parse_format)]
        format: String,

        /// Output file (stdout if not specified)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Verify a single file against the baseline
    Verify {
        /// File to verify
        file: PathBuf,

        /// Base directory with the .sentinel baseline
        #[arg(long, default_value = ".")]
        base: PathBuf,
    },
}

fn parse_algorithm(s: &str) -> Result<HashAlgorithm, String> {
    match s.to_lowercase().as_str() {
        "sha256" | "sha-256" => Ok(HashAlgorithm::Sha256),
        "blake3" => Ok(HashAlgorithm::Blake3),
        _ => Err(format!("Unknown algorithm '{}'. Use: sha256, blake3", s)),
    }
}

fn parse_format(s: &str) -> Result<String, String> {
    match s.to_lowercase().as_str() {
        "json" | "html" | "text" => Ok(s.to_lowercase()),
        _ => Err(format!("Unknown format '{}'. Use: text, json, html", s)),
    }
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Init { path, algorithm } => cmd_init(&path, algorithm),
        Commands::Scan { path, update } => cmd_scan(&path, update),
        Commands::Report {
            path,
            format,
            output,
        } => cmd_report(&path, &format, output.as_deref()),
        Commands::Verify { file, base } => cmd_verify(&file, &base),
    };

    if let Err(e) = result {
        eprintln!("{} {}", "error:".red().bold(), e);
        process::exit(1);
    }
}

fn cmd_init(path: &Path, algorithm: HashAlgorithm) -> Result<(), String> {
    let path = path
        .canonicalize()
        .map_err(|e| format!("Invalid path: {}", e))?;

    println!(
        "{} Initializing sentinel in {}",
        "=>".blue().bold(),
        path.display()
    );
    println!("   Algorithm: {}", algorithm);

    let rules = IgnoreRules::load(&path);
    if !rules.is_empty() {
        println!("   Loaded .sentinelignore rules");
    }

    let scan = scan_directory(&path, algorithm, &rules)?;
    let sentinel_dir = init_baseline(&scan)?;

    println!(
        "{} Baseline created: {} files ({} bytes) tracked",
        "OK".green().bold(),
        scan.total_files,
        scan.total_bytes
    );
    println!("   Baseline stored in {}", sentinel_dir.display());

    Ok(())
}

fn cmd_scan(path: &Path, update: bool) -> Result<(), String> {
    let path = path
        .canonicalize()
        .map_err(|e| format!("Invalid path: {}", e))?;

    let baseline = load_baseline(&path)?;
    let rules = IgnoreRules::load(&path);
    let current = scan_directory(&path, baseline.algorithm, &rules)?;
    let result = diff(&baseline, &current);

    let total_changes = result.added + result.deleted + result.modified + result.permission_changes;

    if total_changes == 0 {
        println!(
            "{} No changes detected ({} files verified)",
            "PASS".green().bold(),
            result.unchanged
        );
    } else {
        println!(
            "{} {} change(s) detected:\n",
            "ALERT".red().bold(),
            total_changes
        );

        for change in &result.changes {
            let (icon, color_fn): (&str, fn(&str) -> ColoredString) = match change.change_type {
                baseline::ChangeType::Added => ("+", |s: &str| s.green()),
                baseline::ChangeType::Deleted => ("-", |s: &str| s.red()),
                baseline::ChangeType::Modified => ("~", |s: &str| s.yellow()),
                baseline::ChangeType::PermissionChanged => ("!", |s: &str| s.purple()),
            };

            println!(
                "  {} {} {}",
                color_fn(&format!("[{}]", icon)),
                change.path.display(),
                change.details.dimmed()
            );
        }

        println!(
            "\n  {} added, {} deleted, {} modified, {} permission changes, {} unchanged",
            result.added.to_string().green(),
            result.deleted.to_string().red(),
            result.modified.to_string().yellow(),
            result.permission_changes.to_string().purple(),
            result.unchanged
        );
    }

    if update {
        save_baseline(&current)?;
        println!("\n{} Baseline updated to current state", "=>".blue().bold());
    }

    Ok(())
}

fn cmd_report(path: &Path, format: &str, output: Option<&Path>) -> Result<(), String> {
    let path = path
        .canonicalize()
        .map_err(|e| format!("Invalid path: {}", e))?;

    let baseline = load_baseline(&path)?;
    let rules = IgnoreRules::load(&path);
    let current = scan_directory(&path, baseline.algorithm, &rules)?;
    let result = diff(&baseline, &current);

    let report_format = match format {
        "json" => ReportFormat::Json,
        "html" => ReportFormat::Html,
        _ => ReportFormat::Text,
    };

    let report = generate_report(&result, report_format);

    match output {
        Some(out_path) => {
            std::fs::write(out_path, &report)
                .map_err(|e| format!("Failed to write report: {}", e))?;
            println!(
                "{} Report written to {}",
                "OK".green().bold(),
                out_path.display()
            );
        }
        None => {
            print!("{}", report);
        }
    }

    Ok(())
}

fn cmd_verify(file: &Path, base: &Path) -> Result<(), String> {
    let base = base
        .canonicalize()
        .map_err(|e| format!("Invalid base path: {}", e))?;
    let file = file
        .canonicalize()
        .map_err(|e| format!("Invalid file path: {}", e))?;

    let baseline = load_baseline(&base)?;
    let relative = file
        .strip_prefix(&base)
        .map_err(|_| "File is not within the monitored directory".to_string())?
        .to_path_buf();

    match baseline.entries.get(&relative) {
        None => {
            println!(
                "{} {} is not in the baseline (unknown file)",
                "WARN".yellow().bold(),
                relative.display()
            );
        }
        Some(entry) => {
            let current_hash = scanner::hash_file(&file, entry.algorithm)?;
            if current_hash == entry.hash {
                println!(
                    "{} {} matches baseline ({})",
                    "PASS".green().bold(),
                    relative.display(),
                    &entry.hash[..12]
                );
            } else {
                println!(
                    "{} {} has been modified!",
                    "FAIL".red().bold(),
                    relative.display()
                );
                println!("  Baseline: {}", entry.hash);
                println!("  Current:  {}", current_hash);
            }
        }
    }

    Ok(())
}
