//! The crate stays a pure core. The compiler enforces most of it: the library is `#![no_std]` (only `core` and
//! `alloc`), so no network, file, environment, process, thread or clock can be reached, and nothing prints. These
//! tests keep the ways around that closed: the attribute stays, no module is pulled in from elsewhere, and the
//! dependencies (read from `cargo metadata`, every table and every target) equal an allow-list.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

const ALLOWED_DEPENDENCIES: [&str; 6] = ["hex", "hmac", "serde", "serde_json", "sha2", "thiserror"];
const ALLOWED_DEV_DEPENDENCIES: [&str; 1] = ["proptest"];

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn sources() -> Vec<(String, String)> {
    fs::read_dir(manifest_dir().join("src"))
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
fn the_library_is_no_std_and_pulls_in_nothing_from_elsewhere() {
    let files = sources();
    assert!(files.len() > 10, "found the sources");
    let lib = files
        .iter()
        .find(|(path, _)| path.ends_with("lib.rs"))
        .unwrap();
    assert!(lib.1.contains("\n#![no_std]\n"), "lib.rs is #![no_std]");
    for (path, text) in &files {
        for token in [
            "extern crate std",
            "std::",
            "#[path",
            "#![path",
            "include!",
            "include_str!",
            "#[macro_use]",
            "#[cfg(feature",
        ] {
            assert!(!text.contains(token), "{path} contains {token}");
        }
    }
}

fn metadata() -> Value {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--offline",
        ])
        .current_dir(manifest_dir())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn names(dependencies: &[&Value], kind: Option<&str>) -> Vec<String> {
    let mut names: Vec<String> = dependencies
        .iter()
        .filter(|d| d["kind"].as_str() == kind)
        .map(|d| d["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn the_dependencies_are_the_allow_list_in_every_table_and_target() {
    let metadata = metadata();
    let package = &metadata["packages"][0];
    assert_eq!(package["name"], "stilebase-protocol");
    let dependencies: Vec<&Value> = package["dependencies"].as_array().unwrap().iter().collect();
    assert_eq!(names(&dependencies, None), ALLOWED_DEPENDENCIES);
    assert_eq!(names(&dependencies, Some("dev")), ALLOWED_DEV_DEPENDENCIES);
    assert_eq!(names(&dependencies, Some("build")), Vec::<String>::new());
    for dependency in &dependencies {
        let name = &dependency["name"];
        assert!(
            dependency["target"].is_null(),
            "{name}: a target-specific dependency"
        );
        assert!(
            dependency["source"]
                .as_str()
                .is_some_and(|s| s.starts_with("registry+")),
            "{name}: not from the registry"
        );
        assert!(
            !dependency["optional"].as_bool().unwrap(),
            "{name}: optional"
        );
    }
    // No default features of a runtime dependency (they bring `std`), no features of the crate's own, no build script.
    for dependency in dependencies.iter().filter(|d| d["kind"].is_null()) {
        assert_eq!(
            dependency["uses_default_features"], false,
            "{}: default features on",
            dependency["name"]
        );
    }
    assert!(package["features"].as_object().unwrap().is_empty());
    assert!(!package["targets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["kind"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k == "custom-build")));
}
