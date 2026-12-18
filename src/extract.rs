//! Finding CVE IDs in free-form text.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

/// Matches IDs like CVE-2021-44228 in any letter case. `\b` stops matches
/// inside other words, such as "XCVE-2021-44228".
static CVE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bCVE-\d{4}-\d{4,}\b").expect("the CVE regex is valid"));

/// Returns every CVE ID in `text`, upper-cased, without duplicates.
pub fn extract_cves(text: &str) -> BTreeSet<String> {
    CVE_RE
        .find_iter(text)
        .map(|m| m.as_str().to_ascii_uppercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ids_and_removes_duplicates() {
        let found = extract_cves("CVE-2021-44228, CVE-2024-3094 and CVE-2021-44228 again");
        let found: Vec<&str> = found.iter().map(String::as_str).collect();
        assert_eq!(found, vec!["CVE-2021-44228", "CVE-2024-3094"]);
    }

    #[test]
    fn normalizes_lowercase_ids() {
        let found = extract_cves("found cve-2021-44228 in log4j");
        assert!(found.contains("CVE-2021-44228"));
    }

    #[test]
    fn handles_long_sequence_numbers() {
        assert!(extract_cves("CVE-2023-1234567").contains("CVE-2023-1234567"));
    }

    #[test]
    fn ignores_ids_glued_to_other_words_and_malformed_ids() {
        assert!(extract_cves("XCVE-2021-44228 CVE-21-1 CVE-2021-123").is_empty());
    }
}
