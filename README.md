# vulnrank

[![CI](https://github.com/braverepost/vulnrank/actions/workflows/ci.yml/badge.svg)](https://github.com/braverepost/vulnrank/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Views](https://hits.sh/github.com/braverepost/vulnrank.svg?label=views&color=007ec6)

> Your scanner found 400 CVEs. **vulnrank** tells you which ones to fix first.

`vulnrank` reads any text (scanner output, a report, a list), finds every CVE ID in it, and ranks them by
real-world risk using two free, public data sources:

- **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)**: CVEs that attackers are known to be exploiting right now.
- **[FIRST EPSS](https://www.first.org/epss/)**: the probability that a CVE will be exploited in the next 30 days.

Why use it:

- **No account, no API key.**
- **Works with any tool.** Pipe in output from Trivy, Grype, Nessus exports, nmap scripts, or a plain text file.
- **Fast and works offline.** Data is cached for a day, and `--offline` uses the cache only.
- **CI-ready.** `--fail-on urgent` fails the build only when something is actually being exploited.
- **Beginner-friendly.** `--explain` says in plain English why each CVE got its priority.

> Status: early development. Expect changes.

## Quick start

```bash
git clone https://github.com/braverepost/vulnrank
cd vulnrank
cargo run -- examples/sample-scan.txt
```

```
PRIORITY   CVE                   EPSS  DETAILS
URGENT     CVE-2021-44228      100.0%  KEV: Apache Log4j2 [ransomware]
...

1 urgent (known exploited), ...
Fix the 1 urgent CVE(s) first: attackers are using them now.
```

## How priorities work

| Priority | Rule |
|---|---|
| `urgent` | In CISA KEV: attackers are already exploiting it |
| `high` | EPSS of 10% or more |
| `moderate` | EPSS of 1% or more |
| `low` | Everything else, including CVEs with no EPSS score |

Within a priority, CVEs are sorted by EPSS score, highest first.

## Usage

```bash
# Pipe in any scanner's output
trivy image nginx:1.20 | vulnrank
grype alpine:3.12 | vulnrank

# Or read files
vulnrank scan1.txt scan2.txt

# Explain each ranking in plain English
vulnrank scan.txt --explain

# Only show what matters
vulnrank scan.txt --min-priority high

# Fail a CI pipeline when a known-exploited CVE shows up
vulnrank scan.txt --fail-on urgent

# Other formats
vulnrank scan.txt --format json
vulnrank scan.txt --format markdown > report.md
```

| Flag | What it does |
|---|---|
| `-f, --format <table\|json\|markdown>` | Output format (default: `table`) |
| `-e, --explain` | Plain-English reasons for each priority |
| `--min-priority <PRIORITY>` | Only show CVEs at or above this priority |
| `--fail-on <PRIORITY>` | Exit with code 1 if any CVE is at or above this priority |
| `--offline` | Use cached data only |
| `--refresh` | Ignore the cache and download fresh data |
| `--no-color` | Turn off colors (`NO_COLOR` works too) |

Exit codes: `0` ok, `1` `--fail-on` matched, `2` error.

Cached data lives in `~/Library/Caches/vulnrank` on macOS and `~/.cache/vulnrank` on Linux.

## Development

```bash
cargo test      # run the tests
cargo fmt       # format the code (CI checks this)
cargo clippy    # lint
```

## Roadmap

- [x] Find CVE IDs in any text, in any letter case
- [x] Flag known-exploited CVEs (CISA KEV), including ransomware use
- [x] EPSS scores and priority ranking
- [x] Local cache and `--offline`
- [x] `--format json|markdown`, `--fail-on`, `--min-priority`, `--explain`
- [x] Tests and CI
- [ ] CVSS severity and a short description from NVD
- [ ] Read `nmap -sV` XML output directly
- [ ] SARIF output for GitHub code scanning
- [ ] Prebuilt binaries, crates.io and Homebrew

## Data sources

This product uses data from CISA's Known Exploited Vulnerabilities Catalog and from FIRST's EPSS. It is not endorsed by CISA or FIRST.

## License

MIT
