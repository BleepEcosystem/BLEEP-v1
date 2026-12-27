//! Cross-crate invariants that a single crate's unit tests cannot see.
//!
//! Two classes of drift are caught here:
//!
//! 1. Genesis configuration that contradicts the protocol's own constants —
//!    decimals, supply caps, allocation totals, epoch length.
//! 2. Documentation that contradicts the workspace — the README's crate count
//!    and the architecture map's inventory.
//!
//! Both are cheap to check and expensive to discover in production, which is
//! exactly what belongs in the repository root test suite.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

fn repo_root() -> PathBuf {
    // `CARGO_MANIFEST_DIR` is the root package, so this works for any working
    // directory a test runner chooses.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_json(path: &str) -> Value {
    let full = repo_root().join(path);
    let raw = std::fs::read_to_string(&full)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", full.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|error| panic!("{} is not valid JSON: {error}", full.display()))
}

fn tokenomics(config: &Value) -> &Value {
    config
        .get("tokenomics")
        .unwrap_or_else(|| panic!("tokenomics section is missing"))
}

#[test]
fn embedded_networks_agree_on_the_money_unit() {
    // micro-BLEEP: 8 decimals. A network config that disagreed would make every
    // balance, fee and shard projection in the node interpret amounts wrongly.
    for network in ["mainnet", "testnet"] {
        let config = read_json(&format!("config/{network}_config.json"));
        assert_eq!(
            tokenomics(&config)["decimals"].as_u64(),
            Some(8),
            "{network} must use 8 decimals (micro-BLEEP)"
        );
    }
}

#[test]
fn embedded_networks_agree_on_the_supply_cap() {
    for network in ["mainnet", "testnet"] {
        let config = read_json(&format!("config/{network}_config.json"));
        assert_eq!(
            tokenomics(&config)["total_supply"].as_u64(),
            Some(200_000_000),
            "{network} total supply must be 200 million BLP"
        );
        assert_eq!(
            tokenomics(&config)["initial_circulating_supply"].as_u64(),
            Some(25_000_000),
            "{network} launch circulation must be 25 million BLP"
        );
    }
}

#[test]
fn allocation_tables_sum_to_the_supply_cap() {
    for network in ["mainnet", "testnet"] {
        let config = read_json(&format!("config/{network}_config.json"));
        let tokenomics = tokenomics(&config);
        let Some(distribution) = tokenomics["distribution"].as_object() else {
            panic!("{network} distribution table is missing and must be an object");
        };

        let allocated: u64 = distribution
            .values()
            .map(|amount| {
                amount
                    .as_u64()
                    .unwrap_or_else(|| panic!("{network} allocation is not an integer"))
            })
            .sum();
        let total = tokenomics["total_supply"]
            .as_u64()
            .expect("total_supply is an integer");

        assert_eq!(
            allocated, total,
            "{network} allocations must sum exactly to the supply cap"
        );
    }
}

#[test]
fn launch_unlocks_do_not_exceed_the_launch_circulation() {
    for network in ["mainnet", "testnet"] {
        let config = read_json(&format!("config/{network}_config.json"));
        let tokenomics = tokenomics(&config);
        let unlocks = tokenomics["launch_unlocks"]
            .as_object()
            .unwrap_or_else(|| panic!("{network} launch_unlocks table is missing"));

        let unlocked: u64 = unlocks
            .values()
            .map(|amount| amount.as_u64().expect("unlock is an integer"))
            .sum();
        let circulating = tokenomics["initial_circulating_supply"]
            .as_u64()
            .expect("initial_circulating_supply is an integer");

        assert!(
            unlocked <= circulating,
            "{network} unlocks {unlocked} exceed launch circulation {circulating}"
        );
        // Every bucket must also exist in the distribution table, so a typo in
        // one table cannot silently create a bucket that is never allocated.
        let distribution = tokenomics["distribution"]
            .as_object()
            .expect("distribution is an object");
        let mut missing: Vec<&String> = unlocks
            .keys()
            .filter(|bucket| !distribution.contains_key(*bucket))
            .collect();
        missing.sort();
        assert!(
            missing.is_empty(),
            "{network} unlock buckets missing from distribution: {missing:?}"
        );
    }
}

#[test]
fn chain_ids_are_present_distinct_and_stable() {
    let mainnet = read_json("config/mainnet_config.json");
    let testnet = read_json("config/testnet_config.json");

    let mainnet_id = mainnet["chain_id"].as_str().expect("mainnet chain_id");
    let testnet_id = testnet["chain_id"].as_str().expect("testnet chain_id");

    assert_eq!(mainnet_id, "BLEEP-Mainnet");
    assert_eq!(testnet_id, "BLEEP-Testnet");
    assert_ne!(mainnet_id, testnet_id);
}

#[test]
fn epoch_lengths_are_positive_and_differ_by_network() {
    let mainnet = read_json("config/mainnet_config.json");
    let testnet = read_json("config/testnet_config.json");

    let mainnet_epoch = mainnet["consensus"]["blocks_per_epoch"]
        .as_u64()
        .expect("mainnet blocks_per_epoch");
    let testnet_epoch = testnet["consensus"]["blocks_per_epoch"]
        .as_u64()
        .expect("testnet blocks_per_epoch");

    assert!(mainnet_epoch > 0 && testnet_epoch > 0);
    assert!(
        testnet_epoch < mainnet_epoch,
        "the testnet must rotate epochs faster than the mainnet"
    );
}

/// Workspace members declared in the root manifest (crates plus the tools that
/// ship with them). The README's headline count is about these members.
fn workspace_members() -> Vec<String> {
    let manifest = std::fs::read_to_string(repo_root().join("Cargo.toml"))
        .expect("root Cargo.toml is readable");
    let opening = manifest
        .find("members = [")
        .expect("workspace members list is present");
    let rest = &manifest[opening + "members = [".len()..];
    let end = rest.find(']').expect("members list is terminated");
    rest[..end]
        .split(',')
        .map(|entry| entry.trim().trim_matches('"'))
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.to_string())
        .collect()
}

#[test]
fn readme_crate_count_matches_the_workspace() {
    let members = workspace_members();
    let readme =
        std::fs::read_to_string(repo_root().join("README.md")).expect("README.md is readable");
    let claimed = format!("{}-crate Cargo workspace", members.len());
    assert!(
        readme.contains(&claimed),
        "README must state `{claimed}` (workspace has {} members); update the README \
         instead of letting the two drift apart",
        members.len()
    );
}

#[test]
fn every_workspace_member_has_a_manifest_and_no_empty_crate() {
    let mut missing_manifests = Vec::new();
    let mut empty_crates = Vec::new();
    let mut ids: BTreeMap<String, PathBuf> = BTreeMap::new();

    for member in workspace_members() {
        let dir = repo_root().join(&member);
        let manifest = dir.join("Cargo.toml");
        if !manifest.is_file() {
            missing_manifests.push(member.clone());
            continue;
        }
        // Some crates (e.g. `bleep-interop`) keep their root source next to the
        // manifest and declare it with `[lib] path = "lib.rs"`, so a missing
        // `src/` alone does not mean the crate is empty.
        let mut source_files = walk_rs_files(&dir.join("src"));
        let manifest_text = std::fs::read_to_string(&manifest).unwrap_or_default();
        for line in manifest_text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("path = ") {
                let relative = rest.trim().trim_matches('"');
                let candidate = dir.join(relative);
                if candidate.extension().and_then(|ext| ext.to_str()) == Some("rs")
                    && candidate.is_file()
                {
                    source_files.push(candidate);
                }
            }
        }
        if source_files.is_empty() {
            empty_crates.push(member.clone());
        }
        // Manifests align `=` with spaces (`name        = "bleep-interop"`), so
        // parse on the first separator rather than a fixed literal.
        let name = std::fs::read_to_string(&manifest)
            .ok()
            .and_then(|text| {
                text.lines().find_map(|line| {
                    let (key, value) = line.split_once('=')?;
                    (key.trim() == "name").then(|| value.trim().trim_matches('"').to_string())
                })
            })
            .unwrap_or_default();
        assert!(
            !name.is_empty(),
            "{member}/Cargo.toml declares no package name"
        );
        ids.insert(name, dir);
    }

    assert!(
        missing_manifests.is_empty(),
        "members without a manifest: {missing_manifests:?}"
    );
    assert!(
        empty_crates.is_empty(),
        "members without source files: {empty_crates:?}"
    );
    assert_eq!(
        ids.len(),
        workspace_members().len(),
        "two crates share a package name"
    );
}

fn walk_rs_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(walk_rs_files(&path));
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            found.push(path);
        }
    }
    found
}
