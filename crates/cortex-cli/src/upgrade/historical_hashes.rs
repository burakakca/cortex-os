//! Embedded historical (`3.5.0`+) template SHA-256 catalog loaded once from
//! `crates/cortex-cli/assets/historical_template_hashes.json` via `include_str!` + `OnceLock`
//! for non-destructive `cortex upgrade` `SAFE_TEMPLATE_UPDATE` classification (`ADR-0001`)
//! and dynamic `bootstrap_profile` inference (`ADR-0018`).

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
    #[serde(default, borrow)]
    profile: Option<&'a str>,
}

/// Optional profile variant tag attached to profile-dependent template hashes in
/// `historical_template_hashes.json` so `profile_infer` derives fallback hashes dynamically
/// without per-release hardcoded Rust tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HistoricalProfileTag {
    Lean,
    Socratic,
    Oss,
    Default,
    LeanOss,
    LeanDefault,
    SocraticOss,
    SocraticDefault,
}

impl HistoricalProfileTag {
    /// Parse a canonical lowercase JSON `"profile"` tag string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "lean" => Some(Self::Lean),
            "socratic" => Some(Self::Socratic),
            "oss" => Some(Self::Oss),
            "default" => Some(Self::Default),
            "lean+oss" => Some(Self::LeanOss),
            "lean+default" => Some(Self::LeanDefault),
            "socratic+oss" => Some(Self::SocraticOss),
            "socratic+default" => Some(Self::SocraticDefault),
            _ => None,
        }
    }

    /// Return the `lean_profile` vote implied by this tag, if any (`true` = lean, `false` = socratic).
    pub const fn lean_vote(self) -> Option<bool> {
        match self {
            Self::Lean | Self::LeanOss | Self::LeanDefault => Some(true),
            Self::Socratic | Self::SocraticOss | Self::SocraticDefault => Some(false),
            Self::Oss | Self::Default => None,
        }
    }

    /// Return the `oss_contributor` vote implied by this tag, if any (`true` = oss, `false` = default).
    pub const fn oss_vote(self) -> Option<bool> {
        match self {
            Self::Oss | Self::LeanOss | Self::SocraticOss => Some(true),
            Self::Default | Self::LeanDefault | Self::SocraticDefault => Some(false),
            Self::Lean | Self::Socratic => None,
        }
    }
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
    profile_entries_by_path: BTreeMap<&'static str, Vec<(&'static str, HistoricalProfileTag)>>,
    profile_by_path_sha: BTreeMap<(&'static str, &'static str), HistoricalProfileTag>,
}

static HISTORICAL_CATALOG: OnceLock<LoadedCatalog> = OnceLock::new();

fn catalog() -> &'static LoadedCatalog {
    HISTORICAL_CATALOG.get_or_init(|| {
        let raw: RawCatalog<'static> = serde_json::from_str(HISTORICAL_HASHES_JSON)
            .expect("embedded historical_template_hashes.json must be valid JSON");
        assert_eq!(raw.schema_version, 1, "historical_template_hashes.json schema_version != 1");
        let mut profile_by_path_sha: BTreeMap<(&'static str, &'static str), HistoricalProfileTag> =
            BTreeMap::new();
        let mut keyed: Vec<((u64, u64, u64), HistoricalVersionEntries)> = raw
            .versions
            .into_iter()
            .map(|(version, rows)| {
                let sv = parse_semver(version)
                    .unwrap_or_else(|| panic!("invalid SemVer key in historical catalog: {version}"));
                let entries = rows
                    .into_iter()
                    .map(|r| {
                        assert!(
                            is_strict_lowercase_sha256(r.sha256),
                            "invalid sha256 for {version} {}",
                            r.path
                        );
                        if let Some(raw_profile) = r.profile {
                            let tag = HistoricalProfileTag::parse(raw_profile).unwrap_or_else(|| {
                                panic!(
                                    "invalid profile tag `{raw_profile}` for {version} {}",
                                    r.path
                                )
                            });
                            if let Some(prev) = profile_by_path_sha.insert((r.path, r.sha256), tag)
                            {
                                assert_eq!(
                                    prev, tag,
                                    "conflicting profile tags for {} {} ({prev:?} vs {tag:?})",
                                    r.path, r.sha256
                                );
                            }
                        }
                        (r.path, r.sha256)
                    })
                    .collect();
                (sv, HistoricalVersionEntries { version, entries })
            })
            .collect();
        keyed.sort_by_key(|a| std::cmp::Reverse(a.0));
        let ordered_desc: Vec<HistoricalVersionEntries> = keyed.into_iter().map(|(_, t)| t).collect();
        let by_version = ordered_desc.iter().enumerate().map(|(i, t)| (t.version, i)).collect();
        let mut profile_entries_by_path: BTreeMap<
            &'static str,
            Vec<(&'static str, HistoricalProfileTag)>,
        > = BTreeMap::new();
        for (&(path, sha), &tag) in &profile_by_path_sha {
            profile_entries_by_path.entry(path).or_default().push((sha, tag));
        }
        LoadedCatalog {
            ordered_desc,
            by_version,
            profile_entries_by_path,
            profile_by_path_sha,
        }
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

/// Return all unique profile-tagged `(sha256, HistoricalProfileTag)` digests for `rel_path`
/// across archived releases (loaded dynamically from `historical_template_hashes.json`).
pub fn historical_profile_entries_for_path(
    rel_path: &str,
) -> &'static [(&'static str, HistoricalProfileTag)] {
    catalog()
        .profile_entries_by_path
        .get(rel_path)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Look up the archived [`HistoricalProfileTag`] for `(rel_path, sha256)`, if tagged.
pub fn historical_profile_tag(rel_path: &str, sha256: &str) -> Option<HistoricalProfileTag> {
    let lower = sha256.to_ascii_lowercase();
    catalog().profile_by_path_sha.get(&(rel_path, lower.as_str())).copied()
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

// Legacy `3.5.0`..=`3.15.0` compatibility handles (frozen). Do NOT add new `HISTORICAL_V*` Rust
// constants for `3.16.0`+ releases — query `historical_version_tables()` or
// `historical_hashes_for_version("<semver>")` dynamically instead.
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
        assert!(tables.len() >= 18, "expected at least 18 historical tables (3.5.0..3.16.0+)");
        for req in ["3.13.0", "3.14.0", "3.14.1", "3.15.0", "3.16.0"] {
            assert!(
                tables.iter().any(|t| t.version == req),
                "missing {req} historical table"
            );
            assert!(
                !historical_hashes_for_version(req).is_empty(),
                "historical_hashes_for_version({req}) unexpectedly empty"
            );
        }
        assert!(
            parse_semver(tables[0].version) >= parse_semver("3.16.0"),
            "newest historical table must be >= 3.16.0, got {}",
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
            // Releases >= 3.16.0 load dynamically without requiring manual `HISTORICAL_V*` constants.
            if parse_semver(tbl.version) >= parse_semver("3.16.0") {
                assert_eq!(
                    historical_hashes_for_version(tbl.version).len(),
                    tbl.entries.len(),
                    "dynamic lookup mismatch for {}",
                    tbl.version
                );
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
        assert_eq!(historical_hashes_for_version("3.16.0").len(), 52);
    }
}
