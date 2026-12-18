//! Turning KEV and EPSS data into a priority for each CVE.

use clap::ValueEnum;
use serde::Serialize;

use crate::epss::{EpssMap, EpssScore};
use crate::kev::{KevEntry, KevMap};

/// EPSS score at or above which a CVE is HIGH priority (10% chance of exploitation in 30 days).
pub const EPSS_HIGH: f64 = 0.10;
/// EPSS score at or above which a CVE is MODERATE priority (1%).
pub const EPSS_MODERATE: f64 = 0.01;

/// How urgently a CVE should be fixed. The order of the variants matters:
/// `Urgent < High < Moderate < Low`, so sorting puts the most urgent first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    /// In CISA KEV: attackers are already exploiting it
    Urgent,
    /// EPSS of 10% or more
    High,
    /// EPSS of 1% or more
    Moderate,
    /// Everything else, including CVEs with no EPSS score
    Low,
}

impl Priority {
    pub fn from_signals(in_kev: bool, epss: Option<f64>) -> Self {
        match (in_kev, epss) {
            (true, _) => Priority::Urgent,
            (false, Some(p)) if p >= EPSS_HIGH => Priority::High,
            (false, Some(p)) if p >= EPSS_MODERATE => Priority::Moderate,
            _ => Priority::Low,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Priority::Urgent => "URGENT",
            Priority::High => "HIGH",
            Priority::Moderate => "MODERATE",
            Priority::Low => "LOW",
        }
    }
}

/// One CVE with everything we know about it.
#[derive(Debug, Serialize)]
pub struct Ranked {
    pub cve: String,
    pub priority: Priority,
    pub kev: Option<KevEntry>,
    pub epss: Option<EpssScore>,
    /// Plain-English reasons for the priority, shown with --explain.
    pub reasons: Vec<String>,
}

impl Ranked {
    /// The EPSS score, or -1 when there is none, so unscored CVEs sort last.
    fn epss_value(&self) -> f64 {
        self.epss.as_ref().map_or(-1.0, |s| s.epss)
    }
}

/// Ranks `cves`: most urgent first, then highest EPSS, then by CVE ID.
pub fn rank(cves: &[String], kev: &KevMap, epss: &EpssMap) -> Vec<Ranked> {
    let mut ranked: Vec<Ranked> = cves
        .iter()
        .map(|cve| {
            let kev_entry = kev.get(cve).cloned();
            let epss_score = epss.get(cve).cloned();
            let priority =
                Priority::from_signals(kev_entry.is_some(), epss_score.as_ref().map(|s| s.epss));
            let reasons = reasons(kev_entry.as_ref(), epss_score.as_ref());
            Ranked {
                cve: cve.clone(),
                priority,
                kev: kev_entry,
                epss: epss_score,
                reasons,
            }
        })
        .collect();

    ranked.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| b.epss_value().total_cmp(&a.epss_value()))
            .then_with(|| a.cve.cmp(&b.cve))
    });
    ranked
}

fn reasons(kev: Option<&KevEntry>, epss: Option<&EpssScore>) -> Vec<String> {
    let mut reasons = Vec::new();
    if let Some(k) = kev {
        reasons.push(format!(
            "Listed in CISA KEV since {}: attackers are actively exploiting it.",
            k.date_added
        ));
        if k.ransomware() {
            reasons.push("Known to be used in ransomware campaigns.".to_string());
        }
        if !k.required_action.is_empty() {
            reasons.push(format!("CISA's required action: {}", k.required_action));
        }
    }
    match epss {
        Some(s) => reasons.push(format!(
            "EPSS: {:.1}% chance of exploitation in the next 30 days (higher than {:.0}% of all CVEs).",
            s.epss * 100.0,
            s.percentile * 100.0
        )),
        None => reasons.push(
            "No EPSS score: the CVE may be very new, reserved or rejected.".to_string(),
        ),
    }
    reasons
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(epss: f64) -> EpssScore {
        EpssScore {
            epss,
            percentile: 0.5,
            date: "2026-01-01".to_string(),
        }
    }

    fn ids(ranked: &[Ranked]) -> Vec<&str> {
        ranked.iter().map(|r| r.cve.as_str()).collect()
    }

    #[test]
    fn thresholds() {
        assert_eq!(Priority::from_signals(true, None), Priority::Urgent);
        assert_eq!(Priority::from_signals(false, Some(0.10)), Priority::High);
        assert_eq!(
            Priority::from_signals(false, Some(0.05)),
            Priority::Moderate
        );
        assert_eq!(Priority::from_signals(false, Some(0.001)), Priority::Low);
        assert_eq!(Priority::from_signals(false, None), Priority::Low);
    }

    #[test]
    fn kev_beats_any_epss_score() {
        let cves = vec!["CVE-2000-0001".to_string(), "CVE-2000-0002".to_string()];
        let mut kev = KevMap::new();
        kev.insert(
            "CVE-2000-0002".to_string(),
            KevEntry {
                cve_id: "CVE-2000-0002".to_string(),
                ..Default::default()
            },
        );
        let mut epss = EpssMap::new();
        epss.insert("CVE-2000-0001".to_string(), score(0.99));
        epss.insert("CVE-2000-0002".to_string(), score(0.001));

        let ranked = rank(&cves, &kev, &epss);
        assert_eq!(ids(&ranked), vec!["CVE-2000-0002", "CVE-2000-0001"]);
        assert_eq!(ranked[0].priority, Priority::Urgent);
        assert_eq!(ranked[1].priority, Priority::High);
    }

    #[test]
    fn sorts_by_epss_and_puts_unscored_last() {
        let cves = vec![
            "CVE-2000-0001".to_string(),
            "CVE-2000-0002".to_string(),
            "CVE-2000-0003".to_string(),
        ];
        let mut epss = EpssMap::new();
        epss.insert("CVE-2000-0002".to_string(), score(0.002));
        epss.insert("CVE-2000-0003".to_string(), score(0.003));

        let ranked = rank(&cves, &KevMap::new(), &epss);
        assert_eq!(
            ids(&ranked),
            vec!["CVE-2000-0003", "CVE-2000-0002", "CVE-2000-0001"]
        );
        assert!(ranked.iter().all(|r| r.priority == Priority::Low));
    }
}
