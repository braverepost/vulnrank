//! CISA's Known Exploited Vulnerabilities (KEV) catalog: CVEs that attackers are
//! known to be using. <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>

use std::collections::HashMap;
use std::fs;

use anyhow::{Context, Result};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};

use crate::cache;

const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// CVE ID -> KEV entry.
pub type KevMap = HashMap<String, KevEntry>;

#[derive(Deserialize)]
struct KevCatalog {
    vulnerabilities: Vec<KevEntry>,
}

/// One entry of the catalog. Fields we don't list are ignored, and missing
/// ones fall back to an empty string instead of failing the whole parse.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct KevEntry {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    pub vendor_project: String,
    pub product: String,
    pub vulnerability_name: String,
    pub date_added: String,
    pub required_action: String,
    pub due_date: String,
    pub known_ransomware_campaign_use: String,
}

impl KevEntry {
    /// True if CISA says ransomware groups are known to use this CVE.
    pub fn ransomware(&self) -> bool {
        self.known_ransomware_campaign_use
            .eq_ignore_ascii_case("known")
    }
}

/// Loads the catalog: from the cache when it is fresh (or with `offline`),
/// otherwise from cisa.gov. If the download fails, an older cached copy is used.
pub fn load(client: &Client, offline: bool, refresh: bool) -> Result<KevMap> {
    let path = cache::cache_dir()?.join("kev.json");
    let use_cache = offline || (!refresh && cache::is_fresh(&path, cache::MAX_AGE));

    if use_cache {
        let body = fs::read_to_string(&path).with_context(|| {
            format!(
                "no cached KEV catalog at {}; run once without --offline first",
                path.display()
            )
        })?;
        return parse(&body);
    }

    match download(client) {
        Ok(body) => {
            // Parse before saving, so a broken download never replaces a good cache.
            let map = parse(&body)?;
            if let Err(err) = fs::write(&path, &body) {
                eprintln!("warning: could not cache the KEV catalog: {err}");
            }
            Ok(map)
        }
        Err(err) => match fs::read_to_string(&path) {
            Ok(body) => {
                eprintln!(
                    "warning: could not update the KEV catalog ({err:#}); using an older cached copy"
                );
                parse(&body)
            }
            Err(_) => Err(err),
        },
    }
}

fn download(client: &Client) -> Result<String> {
    let body = client
        .get(KEV_URL)
        .send()
        .context("could not reach cisa.gov to download the KEV catalog")?
        .error_for_status()?
        .text()?;
    Ok(body)
}

fn parse(body: &str) -> Result<KevMap> {
    let catalog: KevCatalog =
        serde_json::from_str(body).context("could not parse the KEV catalog")?;
    Ok(catalog
        .vulnerabilities
        .into_iter()
        .map(|entry| (entry.cve_id.clone(), entry))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_cisa_format() {
        let body = r#"{
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "count": 1,
            "vulnerabilities": [{
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
                "dateAdded": "2021-12-10",
                "shortDescription": "Apache Log4j2 contains a vulnerability...",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "notes": "",
                "cwes": ["CWE-20"]
            }]
        }"#;
        let map = parse(body).unwrap();
        let entry = &map["CVE-2021-44228"];
        assert_eq!(entry.product, "Log4j2");
        assert!(entry.ransomware());
    }

    #[test]
    fn tolerates_missing_fields() {
        let map = parse(r#"{"vulnerabilities": [{"cveID": "CVE-2020-0001"}]}"#).unwrap();
        assert!(!map["CVE-2020-0001"].ransomware());
    }
}
