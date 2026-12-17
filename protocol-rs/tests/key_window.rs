//! The key window for what visitors bring: collect and probe values signed with the current, pending, previous and
//! leaked previous keys, at the edges of the previous key's window and of the values' own two minutes, together.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use stilebase_protocol::keys::Secret;
use stilebase_protocol::marks::{collect_header, probe_header, WINDOW_SECONDS};
use stilebase_protocol::rotation::KeyVersions;
use stilebase_protocol::signing::{sign, SignedCall, TOLERANCE_SECONDS};

const UNTIL: i64 = 1_792_756_800;
const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn secret_for(version: u32) -> Secret {
    Secret::new(format!("sbsec_key_version_{version}"))
}

fn versions(leaked: bool) -> KeyVersions {
    KeyVersions {
        current: 3,
        pending: Some(4),
        previous: Some(2),
        previous_until: Some(UNTIL),
        previous_leaked: leaked,
    }
}

/// Whether `version` may sign what a visitor brings at `now`: current and pending always, previous only before
/// `previous_until` and never when it was replaced after a leak, any other never.
fn trusted(version: u32, now: i64, leaked: bool) -> bool {
    match version {
        3 | 4 => true,
        2 => now < UNTIL && !leaked,
        _ => false,
    }
}

#[test]
fn collect_and_probe_values_at_every_edge_of_both_windows() {
    let window = i64::try_from(WINDOW_SECONDS).unwrap();
    let mut checked = 0;
    for leaked in [false, true] {
        let keys = versions(leaked);
        for now in [UNTIL - window - 1, UNTIL - 1, UNTIL, UNTIL + 1] {
            for age in [-window - 1, -window, 0, window, window + 1] {
                let made = u64::try_from(now - age).unwrap();
                for version in [1, 2, 3, 4, 5] {
                    let key = secret_for(version);
                    let expected = (trusted(version, now, leaked) && age.abs() <= window)
                        .then(|| NONCE.to_owned());
                    let collect = collect_header(&key, "GET", "/a?b=1", made, NONCE);
                    assert_eq!(
                        keys.collector_nonce(now, secret_for, &collect, "GET", "/a?b=1"),
                        expected,
                        "collect: version {version}, leaked {leaked}, now {now}, age {age}"
                    );
                    assert_eq!(
                        keys.collector_nonce(now, secret_for, &collect, "GET", "/a?b=2"),
                        None,
                        "collect bound to its target"
                    );
                    let probe = probe_header(&key, made, NONCE);
                    assert_eq!(
                        keys.probe_nonce(now, secret_for, &probe),
                        expected,
                        "probe: version {version}, leaked {leaked}, now {now}, age {age}"
                    );
                    assert_eq!(
                        keys.collector_nonce(now, secret_for, &probe, "GET", "/"),
                        None,
                        "a probe value is never a collect"
                    );
                    assert_eq!(
                        keys.probe_nonce(now, secret_for, &collect),
                        None,
                        "a collect value is never a probe"
                    );
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 200);
}

/// A gate's own call is accepted with the previous key until `previous_until`, leaked or not; never after.
#[test]
fn a_gates_own_call_with_the_previous_key_at_the_edge_of_its_window() {
    for leaked in [false, true] {
        let keys = versions(leaked);
        for (now, expected) in [(UNTIL - 1, Ok(2)), (UNTIL, Err(()))] {
            let at = u64::try_from(now).unwrap();
            let signed = sign(&secret_for(2), "POST", "/v1/x", b"{}", at);
            let call = SignedCall {
                timestamp: &signed.timestamp,
                signature: &signed.signature,
                method: "POST",
                path: "/v1/x",
                body: b"{}",
            };
            assert_eq!(
                keys.verifying_version(now, secret_for, &call)
                    .map_err(|_| ()),
                expected,
                "leaked {leaked}, now {now}"
            );
        }
        // Made five minutes before the window closed, checked one second before: still accepted.
        let made = u64::try_from(UNTIL - 1).unwrap() - TOLERANCE_SECONDS;
        let signed = sign(&secret_for(2), "POST", "/v1/x", b"{}", made);
        let call = SignedCall {
            timestamp: &signed.timestamp,
            signature: &signed.signature,
            method: "POST",
            path: "/v1/x",
            body: b"{}",
        };
        assert_eq!(keys.verifying_version(UNTIL - 1, secret_for, &call), Ok(2));
    }
}

/// Each accepted version's secret is derived once, the current first, and the search stops at the first that
/// verifies: a value signed with the current key never asks for the others.
#[test]
fn versions_are_tried_current_first_and_stop_at_the_first_match() {
    let keys = versions(false);
    let asked = std::cell::RefCell::new(Vec::new());
    let tracking = |version: u32| {
        asked.borrow_mut().push(version);
        secret_for(version)
    };
    let made = u64::try_from(UNTIL - 10).unwrap();
    let current = collect_header(&secret_for(3), "GET", "/", made, NONCE);
    assert!(keys
        .collector_nonce(UNTIL - 10, tracking, &current, "GET", "/")
        .is_some());
    assert_eq!(*asked.borrow(), [3]);
    asked.borrow_mut().clear();
    let previous = collect_header(&secret_for(2), "GET", "/", made, NONCE);
    assert!(keys
        .collector_nonce(UNTIL - 10, tracking, &previous, "GET", "/")
        .is_some());
    assert_eq!(*asked.borrow(), [3, 4, 2]);
}
