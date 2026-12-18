//! Printing results as a table, JSON or Markdown.

use std::io::{self, Write};

use anyhow::Result;

use crate::rank::{EPSS_HIGH, Priority, Ranked};

/// Wraps `text` in an ANSI color code when `color` is on.
fn paint(color: bool, code: &str, text: &str) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn priority_color(priority: Priority) -> &'static str {
    match priority {
        Priority::Urgent => "1;31", // bold red
        Priority::High => "31",     // red
        Priority::Moderate => "33", // yellow
        Priority::Low => "2",       // dim
    }
}

fn epss_text(r: &Ranked) -> String {
    r.epss
        .as_ref()
        .map_or_else(|| "-".to_string(), |s| format!("{:.1}%", s.epss * 100.0))
}

/// A colored, aligned table for people reading in a terminal.
pub fn print_table(ranked: &[Ranked], total: usize, color: bool, explain: bool) -> Result<()> {
    let mut out = io::stdout().lock();

    if ranked.is_empty() {
        writeln!(
            out,
            "No CVEs at or above that priority ({total} found in total)."
        )?;
        return Ok(());
    }

    writeln!(
        out,
        "{:<10} {:<18} {:>7}  DETAILS",
        "PRIORITY", "CVE", "EPSS"
    )?;
    for r in ranked {
        // Pad before coloring, so the invisible color codes don't break the alignment.
        let label = format!("{:<10}", r.priority.label());
        let details = match &r.kev {
            Some(k) => {
                let ransomware = if k.ransomware() { " [ransomware]" } else { "" };
                format!("KEV: {} {}{}", k.vendor_project, k.product, ransomware)
            }
            None => String::new(),
        };
        writeln!(
            out,
            "{} {:<18} {:>7}  {}",
            paint(color, priority_color(r.priority), &label),
            r.cve,
            epss_text(r),
            details.trim_end()
        )?;
        if explain {
            for reason in &r.reasons {
                writeln!(out, "{:11}- {reason}", "")?;
            }
            writeln!(out)?;
        }
    }

    let count = |p: Priority| ranked.iter().filter(|r| r.priority == p).count();
    let urgent = count(Priority::Urgent);
    writeln!(out)?;
    if ranked.len() < total {
        writeln!(out, "Showing {} of {total} CVEs.", ranked.len())?;
    }
    writeln!(
        out,
        "{} urgent (known exploited), {} high (EPSS {:.0}%+), {} moderate, {} low.",
        urgent,
        count(Priority::High),
        EPSS_HIGH * 100.0,
        count(Priority::Moderate),
        count(Priority::Low)
    )?;
    if urgent > 0 {
        let msg = format!("Fix the {urgent} urgent CVE(s) first: attackers are using them now.");
        writeln!(out, "{}", paint(color, "1", &msg))?;
    }
    Ok(())
}

/// Machine-readable output for scripts and other tools.
pub fn print_json(ranked: &[Ranked]) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, ranked)?;
    writeln!(out)?;
    Ok(())
}

/// A Markdown table to paste into a report, a ticket or a GitHub issue.
pub fn print_markdown(ranked: &[Ranked]) -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "| Priority | CVE | EPSS | In KEV since | Ransomware |")?;
    writeln!(out, "|---|---|---|---|---|")?;
    for r in ranked {
        let (kev_date, ransomware) = match &r.kev {
            Some(k) => (
                k.date_added.as_str(),
                if k.ransomware() { "yes" } else { "" },
            ),
            None => ("", ""),
        };
        writeln!(
            out,
            "| {} | [{cve}](https://nvd.nist.gov/vuln/detail/{cve}) | {} | {} | {} |",
            r.priority.label(),
            epss_text(r),
            kev_date,
            ransomware,
            cve = r.cve
        )?;
    }
    Ok(())
}
