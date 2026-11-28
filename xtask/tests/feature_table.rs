//! Gate: the crate docs' feature table lists every feature `Cargo.toml` declares, and no
//! other. It is the one list of features a reader sees on docs.rs.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

fn read(rel: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives directly under the repository root")
        .to_path_buf();
    fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("{rel} is readable: {e}"))
}

fn declared() -> BTreeSet<String> {
    let mut features = BTreeSet::new();
    let mut in_features = false;
    for line in read("Cargo.toml").lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_features = line == "[features]";
        } else if in_features
            && !line.starts_with('#')
            && let Some((key, _)) = line.split_once('=')
        {
            let key = key.trim();
            let is_per_os_native =
                key != "pac-native" && key.starts_with("pac-") && key.ends_with("-native");
            if key != "default" && !is_per_os_native {
                features.insert(key.to_owned());
            }
        }
    }
    features
}

fn documented() -> BTreeSet<String> {
    let mut rows = BTreeSet::new();
    let mut in_table = false;
    for line in read("src/lib.rs").lines() {
        let cell = line.strip_prefix("//! ").unwrap_or("");
        if cell.starts_with("| Feature | Default |") {
            in_table = true;
        } else if !in_table || !cell.starts_with('|') {
            in_table = false;
        } else if let Some(name) = cell.strip_prefix("| `").and_then(|r| r.split('`').next()) {
            rows.insert(name.to_owned());
        }
    }
    rows
}

#[test]
fn the_crate_docs_list_every_feature_and_no_other() {
    let declared = declared();
    assert!(
        declared.len() >= 8,
        "read only {declared:?} from Cargo.toml"
    );
    assert_eq!(
        documented(),
        declared,
        "`src/lib.rs`'s feature table and `[features]` disagree"
    );
}
