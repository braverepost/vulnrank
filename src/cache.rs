//! Where downloaded data is stored between runs, so vulnrank is fast and works offline.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};

/// How long downloaded data is trusted before it is fetched again.
/// Both CISA KEV and EPSS are updated about once a day.
pub const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// The cache folder, created if needed. On macOS this is ~/Library/Caches/vulnrank,
/// on Linux ~/.cache/vulnrank.
pub fn cache_dir() -> Result<PathBuf> {
    let base = dirs::cache_dir().context("could not find a cache folder for this user")?;
    let dir = base.join("vulnrank");
    fs::create_dir_all(&dir).with_context(|| format!("could not create {}", dir.display()))?;
    Ok(dir)
}

/// True if `path` exists and was written less than `max_age` ago.
pub fn is_fresh(path: &Path, max_age: Duration) -> bool {
    fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
        .is_some_and(|age| age < max_age)
}

/// Seconds since 1970, used to timestamp cache entries.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
