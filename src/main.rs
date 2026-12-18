mod cache;
mod epss;
mod extract;
mod kev;
mod output;
mod rank;

use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, ValueEnum};
use reqwest::blocking::Client;

use crate::rank::Priority;

/// Rank CVEs by real-world exploitation, so you know what to fix first.
///
/// vulnrank reads text from files or stdin (scanner output, a report, a list),
/// finds every CVE ID in it, and ranks them using CISA's Known Exploited
/// Vulnerabilities catalog (KEV) and FIRST's exploit prediction scores (EPSS).
///
/// Examples:
///   trivy image nginx:1.20 | vulnrank
///   vulnrank scan.txt --explain
///   vulnrank scan.txt --fail-on urgent    (exit code 1 if anything is in KEV)
///
/// Exit codes: 0 = ok, 1 = --fail-on matched, 2 = error.
#[derive(Parser)]
#[command(version, verbatim_doc_comment)]
struct Cli {
    /// Files to read CVE IDs from. Reads stdin when none are given.
    files: Vec<PathBuf>,

    /// Output format
    #[arg(short, long, value_enum, default_value_t = Format::Table)]
    format: Format,

    /// Explain in plain English why each CVE got its priority
    #[arg(short, long)]
    explain: bool,

    /// Only show CVEs at or above this priority
    #[arg(long, value_enum, value_name = "PRIORITY")]
    min_priority: Option<Priority>,

    /// Exit with code 1 if any CVE is at or above this priority (for CI pipelines)
    #[arg(long, value_enum, value_name = "PRIORITY")]
    fail_on: Option<Priority>,

    /// Use cached data only and don't connect to the internet
    #[arg(long, conflicts_with = "refresh")]
    offline: bool,

    /// Ignore the cache and download fresh data
    #[arg(long)]
    refresh: bool,

    /// Turn off colors (the NO_COLOR environment variable works too)
    #[arg(long)]
    no_color: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Format {
    /// A colored table for the terminal
    Table,
    /// JSON for scripts and other tools
    Json,
    /// A Markdown table for reports and tickets
    Markdown,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    let text = read_input(&cli.files)?;
    let cves: Vec<String> = extract::extract_cves(&text).into_iter().collect();
    if cves.is_empty() {
        eprintln!("No CVE IDs found in the input.");
        return Ok(ExitCode::SUCCESS);
    }

    let client = http_client()?;
    let kev = kev::load(&client, cli.offline, cli.refresh)?;
    let epss = epss::load(&client, &cves, cli.offline, cli.refresh)?;
    let mut ranked = rank::rank(&cves, &kev, &epss);

    // Decide the exit code before --min-priority hides anything.
    let failed = cli
        .fail_on
        .is_some_and(|threshold| ranked.iter().any(|r| r.priority <= threshold));
    if let Some(min) = cli.min_priority {
        ranked.retain(|r| r.priority <= min);
    }

    match cli.format {
        Format::Table => {
            let color = !cli.no_color
                && std::env::var_os("NO_COLOR").is_none()
                && io::stdout().is_terminal();
            output::print_table(&ranked, cves.len(), color, cli.explain)?;
        }
        Format::Json => output::print_json(&ranked)?,
        Format::Markdown => output::print_markdown(&ranked)?,
    }

    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// Reads all the given files, or stdin when there are none.
/// Invalid UTF-8 (e.g. binary scanner output) is replaced instead of failing.
fn read_input(files: &[PathBuf]) -> Result<String> {
    if files.is_empty() {
        if io::stdin().is_terminal() {
            bail!(
                "no input. Pipe scanner output in, or pass a file:\n  \
                 trivy image nginx | vulnrank\n  \
                 vulnrank scan.txt"
            );
        }
        let mut bytes = Vec::new();
        io::stdin()
            .read_to_end(&mut bytes)
            .context("could not read stdin")?;
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }

    let mut text = String::new();
    for path in files {
        let bytes = fs::read(path).with_context(|| format!("could not read {}", path.display()))?;
        text.push_str(&String::from_utf8_lossy(&bytes));
        text.push('\n');
    }
    Ok(text)
}

fn http_client() -> Result<Client> {
    Client::builder()
        .user_agent(concat!("vulnrank/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(30))
        .build()
        .context("could not set up the HTTP client")
}
