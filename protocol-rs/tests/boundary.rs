//! The crate stays a pure core: no network, file system, environment, process or clock in `src`, and no dependency
//! beyond the allow-list below (a new one needs a reason in the pull request and a change here).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use std::fs;
use std::path::Path;

const FORBIDDEN: [&str; 8] = [
    "std::net",
    "std::fs",
    "std::env",
    "std::process",
    "SystemTime",
    "Instant",
    "std::thread",
    "tokio",
];

const ALLOWED_DEPENDENCIES: [&str; 6] = ["hex", "hmac", "serde", "serde_json", "sha2", "thiserror"];

fn sources() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (
                path.display().to_string(),
                fs::read_to_string(&path).unwrap(),
            )
        })
        .collect()
}

#[test]
fn src_touches_no_network_file_environment_process_or_clock() {
    let files = sources();
    assert!(files.len() > 5, "found the sources");
    for (path, text) in files {
        for token in FORBIDDEN {
            assert!(!text.contains(token), "{path} uses {token}");
        }
    }
}

#[test]
fn the_dependencies_are_the_allow_list() {
    let manifest =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let mut names = Vec::new();
    let mut inside = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == "[dependencies]";
            continue;
        }
        if inside && !line.is_empty() && !line.starts_with('#') {
            names.push(line.split('=').next().unwrap().trim().to_owned());
        }
    }
    names.sort();
    assert_eq!(names, ALLOWED_DEPENDENCIES);
}
