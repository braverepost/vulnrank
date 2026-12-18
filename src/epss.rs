//! FIRST's Exploit Prediction Scoring System (EPSS): the probability that a CVE
//! will be exploited in the next 30 days. <https://www.first.org/epss/>

use std::collections::HashMap;
use std::fs;

use anyhow::{Context, Result};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};

use crate::cache;

const EPSS_URL: &str = "https://api.first.org/data/v1/epss";
/// The API returns at most 100 rows per request, so ask for 100 CVEs at a time.
const BATCH_SIZE: usize = 100;
/// Cache entries older than this are deleted, so the file doesn't grow forever.
const PRUNE_AFTER_SECS: u64 = 7 * 24 * 60 * 60;

/// CVE ID -> EPSS score. CVEs without a score are left out.
pub type EpssMap = HashMap<String, EpssScore>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpssScore {
    /// Probability of exploitation in the next 30 days, from 0.0 to 1.0.
    pub epss: f64,
    /// Share of all scored CVEs with a lower score, from 0.0 to 1.0.
    pub percentile: f64,
    /// The day the score was calculated.
    pub date: String,
}

/// One cached lookup. `score` is None when EPSS has no score for the CVE,
/// which we remember too so we don't ask again on every run.
#[derive(Serialize, Deserialize)]
struct CacheEntry {
    score: Option<EpssScore>,
    fetched: u64,
}

#[derive(Deserialize)]
struct EpssResponse {
    data: Vec<EpssRow>,
}

/// The API sends numbers as strings, e.g. "0.944010000".
#[derive(Deserialize)]
struct EpssRow {
    cve: String,
    epss: String,
    percentile: String,
    date: String,
}

/// Looks up EPSS scores for `cves`, using the cache for anything fetched in the
/// last day. If the API can't be reached, cached scores are still returned.
pub fn load(client: &Client, cves: &[String], offline: bool, refresh: bool) -> Result<EpssMap> {
    let path = cache::cache_dir()?.join("epss.json");
    let mut cache: HashMap<String, CacheEntry> = fs::read_to_string(&path)
        .ok()
        .and_then(|body| serde_json::from_str(&body).ok())
        .unwrap_or_default();
    let now = cache::now_unix();
    let max_age = cache::MAX_AGE.as_secs();

    if !offline {
        let missing: Vec<&String> = cves
            .iter()
            .filter(|cve| {
                refresh
                    || cache
                        .get(*cve)
                        .is_none_or(|entry| now.saturating_sub(entry.fetched) > max_age)
            })
            .collect();

        let mut fetched_any = false;
        for batch in missing.chunks(BATCH_SIZE) {
            match fetch_batch(client, batch) {
                Ok(scores) => {
                    fetched_any = true;
                    for cve in batch {
                        let score = scores.get(cve.as_str()).cloned();
                        cache.insert(
                            (*cve).clone(),
                            CacheEntry {
                                score,
                                fetched: now,
                            },
                        );
                    }
                }
                Err(err) => {
                    eprintln!(
                        "warning: could not fetch EPSS scores ({err:#}); using cached scores where available"
                    );
                    break;
                }
            }
        }

        if fetched_any {
            cache.retain(|_, entry| now.saturating_sub(entry.fetched) < PRUNE_AFTER_SECS);
            match serde_json::to_string(&cache) {
                Ok(body) => {
                    if let Err(err) = fs::write(&path, body) {
                        eprintln!("warning: could not cache EPSS scores: {err}");
                    }
                }
                Err(err) => eprintln!("warning: could not cache EPSS scores: {err}"),
            }
        }
    }

    Ok(cves
        .iter()
        .filter_map(|cve| {
            let score = cache.get(cve)?.score.clone()?;
            Some((cve.clone(), score))
        })
        .collect())
}

fn fetch_batch(client: &Client, cves: &[&String]) -> Result<EpssMap> {
    let ids: Vec<&str> = cves.iter().map(|cve| cve.as_str()).collect();
    let url = format!("{EPSS_URL}?cve={}", ids.join(","));
    let body = client
        .get(&url)
        .send()
        .context("could not reach api.first.org")?
        .error_for_status()?
        .text()?;
    parse(&body)
}

fn parse(body: &str) -> Result<EpssMap> {
    let response: EpssResponse =
        serde_json::from_str(body).context("could not parse the EPSS response")?;
    response
        .data
        .into_iter()
        .map(|row| -> Result<(String, EpssScore)> {
            let score = EpssScore {
                epss: row.epss.parse().context("bad EPSS score in response")?,
                percentile: row
                    .percentile
                    .parse()
                    .context("bad EPSS percentile in response")?,
                date: row.date,
            };
            Ok((row.cve, score))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_first_api_format() {
        let body = r#"{
            "status": "OK", "status-code": 200, "version": "1.0", "access": "public",
            "total": 1, "offset": 0, "limit": 100,
            "data": [{"cve": "CVE-2021-44228", "epss": "0.944010000",
                      "percentile": "0.999990000", "date": "2026-12-17"}]
        }"#;
        let scores = parse(body).unwrap();
        let score = &scores["CVE-2021-44228"];
        assert!((score.epss - 0.94401).abs() < 1e-9);
        assert_eq!(score.date, "2026-12-17");
    }

    #[test]
    fn empty_response_gives_no_scores() {
        let scores = parse(r#"{"status": "OK", "data": []}"#).unwrap();
        assert!(scores.is_empty());
    }
}
