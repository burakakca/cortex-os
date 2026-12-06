//! Embedded historical (`3.5.0`..`3.15.0+`) template SHA-256 catalog loaded once from
//! `crates/cortex-cli/assets/historical_template_hashes.json` via `include_str!` + `OnceLock`
//! for non-destructive `cortex upgrade` `SAFE_TEMPLATE_UPDATE` classification (`ADR-0001`).

#![forbid(unsafe_code)]

use crate::upgrade::manifest::{is_strict_lowercase_sha256, parse_semver};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::OnceLock;

const HISTORICAL_HASHES_JSON: &str = include_str!("../../assets/historical_template_hashes.json");

#[derive(Deserialize)]
struct RawCatalog<'a> {
    schema_version: u32,
    #[serde(borrow)]
    versions: BTreeMap<&'a str, Vec<RawEntry<'a>>>,
}

#[derive(Deserialize)]
struct RawEntry<'a> {
    #[serde(borrow)]
    path: &'a str,
    #[serde(borrow)]
    sha256: &'a str,
}

/// All historical `(rel_path, sha256)` template digests belonging to a single release version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalVersionEntries {
    pub version: &'static str,
    pub entries: Vec<(&'static str, &'static str)>,
}

struct LoadedCatalog {
    ordered_desc: Vec<HistoricalVersionEntries>,
    by_version: BTreeMap<&'static str, usize>,
}

static HISTORICAL_CATALOG: OnceLock<LoadedCatalog> = OnceLock::new();

fn catalog() -> &'static LoadedCatalog {
    HISTORICAL_CATALOG.get_or_init(|| {
        let raw: RawCatalog<'static> = serde_json::from_str(HISTORICAL_HASHES_JSON)
            .expect("embedded historical_template_hashes.json must be valid JSON");
        assert_eq!(raw.schema_version, 1, "historical_template_hashes.json schema_version != 1");
        let mut keyed: Vec<((u64, u64, u64), HistoricalVersionEntries)> = raw
            .versions
            .into_iter()
            .map(|(version, rows)| {
                let sv = parse_semver(version)
                    .unwrap_or_else(|| panic!("invalid SemVer key in historical catalog: {version}"));
                let entries = rows
                    .into_iter()
                    .map(|r| {
                        assert!(is_strict_lowercase_sha256(r.sha256), "invalid sha256 for {version} {}", r.path);
                        (r.path, r.sha256)
                    })
                    .collect();
                (sv, HistoricalVersionEntries { version, entries })
            })
            .collect();
        keyed.sort_by_key(|a| std::cmp::Reverse(a.0));
        let ordered_desc: Vec<HistoricalVersionEntries> = keyed.into_iter().map(|(_, t)| t).collect();
        let by_version = ordered_desc.iter().enumerate().map(|(i, t)| (t.version, i)).collect();
        LoadedCatalog { ordered_desc, by_version }
    })
}

/// Return all embedded historical version tables ordered newest-first by SemVer.
pub fn historical_version_tables() -> &'static [HistoricalVersionEntries] {
    &catalog().ordered_desc
}

/// Return the embedded `(rel_path, sha256)` slice for a specific historical release version.
pub fn historical_hashes_for_version(version: &str) -> &'static [(&'static str, &'static str)] {
    let cat = catalog();
    cat.by_version.get(version).map(|&i| cat.ordered_desc[i].entries.as_slice()).unwrap_or(&[])
}

/// Zero-overhead `Copy` view onto one release version's historical SHA-256 slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoricalVersionTable(&'static str);

impl HistoricalVersionTable {
    pub const fn new(version: &'static str) -> Self { Self(version) }
    pub const fn version(self) -> &'static str { self.0 }
    pub fn as_slice(self) -> &'static [(&'static str, &'static str)] { historical_hashes_for_version(self.0) }
    pub fn iter(self) -> std::slice::Iter<'static, (&'static str, &'static str)> { self.as_slice().iter() }
    pub fn len(self) -> usize { self.as_slice().len() }
    pub fn is_empty(self) -> bool { self.as_slice().is_empty() }
}

impl Deref for HistoricalVersionTable {
    type Target = [(&'static str, &'static str)];
    fn deref(&self) -> &Self::Target { self.as_slice() }
}

impl AsRef<[(&'static str, &'static str)]> for HistoricalVersionTable {
    fn as_ref(&self) -> &[(&'static str, &'static str)] { self.as_slice() }
}

impl IntoIterator for HistoricalVersionTable {
    type Item = &'static (&'static str, &'static str);
    type IntoIter = std::slice::Iter<'static, (&'static str, &'static str)>;
    fn into_iter(self) -> Self::IntoIter { self.as_slice().iter() }
}

impl IntoIterator for &HistoricalVersionTable {
    type Item = &'static (&'static str, &'static str);
    type IntoIter = std::slice::Iter<'static, (&'static str, &'static str)>;
    fn into_iter(self) -> Self::IntoIter { self.as_slice().iter() }
}

pub const HISTORICAL_V350_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.5.0");
pub const HISTORICAL_V360_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.6.0");
pub const HISTORICAL_V370_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.7.0");
pub const HISTORICAL_V371_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.7.1");
pub const HISTORICAL_V380_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.8.0");
pub const HISTORICAL_V381_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.8.1");
pub const HISTORICAL_V390_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.9.0");
pub const HISTORICAL_V391_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.9.1");
pub const HISTORICAL_V3100_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.10.0");
pub const HISTORICAL_V3101_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.10.1");
pub const HISTORICAL_V3110_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.11.0");
pub const HISTORICAL_V3112_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.11.2");
pub const HISTORICAL_V312_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.12.0");
pub const HISTORICAL_V313_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.13.0");
pub const HISTORICAL_V314_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.14.0");
pub const HISTORICAL_V3141_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.14.1");
pub const HISTORICAL_V3150_HASHES: HistoricalVersionTable = HistoricalVersionTable::new("3.15.0");

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn historical_json_catalog_is_semver_ordered_unique_and_covers_all_versions() {
        let tables = historical_version_tables();
        assert!(tables.len() >= 17, "expected at least 17 historical tables (3.5.0..3.15.0+)");
        assert!(tables.iter().any(|t| t.version == "3.13.0"), "missing 3.13.0 historical table");
        assert!(tables.iter().any(|t| t.version == "3.14.0"), "missing 3.14.0 historical table");
        assert!(tables.iter().any(|t| t.version == "3.14.1"), "missing 3.14.1 historical table");
        assert!(tables.iter().any(|t| t.version == "3.15.0"), "missing 3.15.0 historical table");
        assert!(
            parse_semver(tables[0].version) >= parse_semver("3.15.0"),
            "newest historical table must be >= 3.15.0, got {}",
            tables[0].version
        );
        assert_eq!(tables.last().map(|t| t.version), Some("3.5.0"));

        for pair in tables.windows(2) {
            let a = parse_semver(pair[0].version).expect("semver a");
            let b = parse_semver(pair[1].version).expect("semver b");
            assert!(a > b, "tables must be strictly descending: {} vs {}", pair[0].version, pair[1].version);
        }

        for tbl in tables {
            assert!(!tbl.entries.is_empty(), "empty historical table for {}", tbl.version);
            let mut seen = BTreeSet::new();
            for &(path, sha) in &tbl.entries {
                assert!(is_strict_lowercase_sha256(sha), "invalid sha for {} {}", tbl.version, path);
                assert!(seen.insert((path, sha)), "duplicate entry in {} for {} {}", tbl.version, path, sha);
            }
        }

        assert_eq!(HISTORICAL_V350_HASHES.len(), 12);
        assert_eq!(HISTORICAL_V360_HASHES.len(), 23);
        assert_eq!(HISTORICAL_V370_HASHES.len(), 1);
        assert_eq!(HISTORICAL_V371_HASHES.len(), 19);
        assert_eq!(HISTORICAL_V380_HASHES.len(), 5);
        assert_eq!(HISTORICAL_V381_HASHES.len(), 16);
        assert_eq!(HISTORICAL_V390_HASHES.len(), 25);
        assert_eq!(HISTORICAL_V391_HASHES.len(), 22);
        assert_eq!(HISTORICAL_V3100_HASHES.len(), 8);
        assert_eq!(HISTORICAL_V3101_HASHES.len(), 8);
        assert_eq!(HISTORICAL_V3110_HASHES.len(), 9);
        assert_eq!(HISTORICAL_V3112_HASHES.len(), 10);
        assert_eq!(HISTORICAL_V312_HASHES.len(), 9);
        assert_eq!(HISTORICAL_V313_HASHES.len(), 52);
        assert_eq!(HISTORICAL_V314_HASHES.len(), 52);
        assert_eq!(HISTORICAL_V3141_HASHES.len(), 52);
        assert_eq!(HISTORICAL_V3150_HASHES.len(), 52);
    }
}
