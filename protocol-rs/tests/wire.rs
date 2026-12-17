//! What the shared vectors do not cover: refusals, the collect and probe headers, key rotation, redaction, and the
//! documents' round trips. Expected HMACs were computed with an independent implementation (Node's crypto).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::json;
use stilebase_protocol::answer::read_answer;
use stilebase_protocol::decide::{DecideBody, Delivery, SettleBody};
use stilebase_protocol::enroll::{read_enroll_answer, EnrollRequest, EnrollStatus, Source};
use stilebase_protocol::error::{DocumentError, SignatureError};
use stilebase_protocol::keys::{parse_install_key, parse_site_key, Secret};
use stilebase_protocol::marks::{canonical_target, collect_header, probe_header};
use stilebase_protocol::rotation::KeyVersions;
use stilebase_protocol::signing::{sign, verify, SignedCall};

/// The one-secret checks, through the key versions a verifier uses (one version, so one trusted key).
fn collector_nonce(
    secret: &Secret,
    value: &str,
    method: &str,
    target: &str,
    now: u64,
) -> Option<String> {
    let secret = secret.clone();
    KeyVersions::new(1).collector_nonce(
        i64::try_from(now).unwrap_or(i64::MAX),
        move |_| secret.clone(),
        value,
        method,
        target,
    )
}

fn probe_nonce(secret: &Secret, value: &str, now: u64) -> Option<String> {
    let secret = secret.clone();
    KeyVersions::new(1).probe_nonce(
        i64::try_from(now).unwrap_or(i64::MAX),
        move |_| secret.clone(),
        value,
    )
}

const NOW: u64 = 1_792_756_800;
const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn secret() -> Secret {
    Secret::new("sbsec_test_secret")
}

fn call<'a>(
    signed: &'a stilebase_protocol::signing::SignedHeaders,
    body: &'a [u8],
) -> SignedCall<'a> {
    SignedCall {
        timestamp: &signed.timestamp,
        signature: &signed.signature,
        method: "POST",
        path: "/v1/gate/sites/x/decide",
        body,
    }
}

#[test]
fn a_call_is_refused_when_anything_about_it_changed() {
    let signed = sign(&secret(), "POST", "/v1/gate/sites/x/decide", b"{}", NOW);
    assert_eq!(verify(&secret(), &call(&signed, b"{}"), NOW), Ok(()));
    assert_eq!(
        verify(&secret(), &call(&signed, b"{ }"), NOW),
        Err(SignatureError::Mismatch)
    );
    assert_eq!(
        verify(&Secret::new("sbsec_other"), &call(&signed, b"{}"), NOW),
        Err(SignatureError::Mismatch)
    );
    let moved = SignedCall {
        path: "/v1/gate/sites/y/decide",
        ..call(&signed, b"{}")
    };
    assert_eq!(
        verify(&secret(), &moved, NOW),
        Err(SignatureError::Mismatch)
    );
    let lower = SignedCall {
        method: "post",
        ..call(&signed, b"{}")
    };
    assert_eq!(
        verify(&secret(), &lower, NOW),
        Ok(()),
        "the method is signed upper-case"
    );
}

#[test]
fn a_call_is_refused_outside_five_minutes_either_way() {
    let signed = sign(&secret(), "POST", "/v1/gate/sites/x/decide", b"", NOW);
    let c = call(&signed, b"");
    assert_eq!(verify(&secret(), &c, NOW + 300), Ok(()));
    assert_eq!(verify(&secret(), &c, NOW - 300), Ok(()));
    assert_eq!(
        verify(&secret(), &c, NOW + 301),
        Err(SignatureError::OutsideWindow)
    );
    assert_eq!(
        verify(&secret(), &c, NOW - 301),
        Err(SignatureError::OutsideWindow)
    );
}

fn with<'a>(timestamp: &'a str, signature: &'a str) -> SignedCall<'a> {
    SignedCall {
        timestamp,
        signature,
        method: "POST",
        path: "/p",
        body: b"",
    }
}

#[test]
fn malformed_headers_are_refused_before_any_hashing() {
    let good = sign(&secret(), "POST", "/p", b"", NOW);
    for timestamp in [
        "",
        "abc",
        "-5",
        "1.5",
        " 1792756800",
        "99999999999999999999999",
    ] {
        assert_eq!(
            verify(&secret(), &with(timestamp, &good.signature), NOW),
            Err(SignatureError::MalformedTimestamp),
            "{timestamp:?}"
        );
    }
    let hex = good.signature.trim_start_matches("v2=").to_owned();
    for signature in [
        String::new(),
        "v1=".to_owned() + &hex,
        hex.clone(),
        format!("v2={}", hex.to_uppercase()),
        format!("v2={hex}0"),
    ] {
        assert_eq!(
            verify(&secret(), &with(&good.timestamp, &signature), NOW),
            Err(SignatureError::MalformedSignature),
            "{signature:?}"
        );
    }
}

#[test]
fn a_secret_longer_than_a_block_signs_as_hmac_defines() {
    // Computed with Node's crypto: HMAC-SHA256 keyed with 100 "x" of the canonical string.
    let long = Secret::new("x".repeat(100));
    let signed = sign(&long, "GET", "/p", b"", NOW);
    assert_eq!(
        signed.signature,
        "v2=20ad290eb5fbd8201dcdc0f95b09cafe23284c04a74a13ae01148279ab6609f8"
    );
}

#[test]
fn the_collect_header_is_bound_to_the_request_and_the_probe_header_is_not() {
    let collect = collect_header(&secret(), "get", "/a%2fb/c?x=%7e&y=%20z", NOW, NONCE);
    assert_eq!(
        collect,
        format!(
            "t={NOW},n={NONCE},v1=903fcebfb2c827e385ce75251a7d9499989b70e1af84d144f645bd015f88a0f9"
        )
    );
    // Any spelling of the same target verifies; another target or method does not.
    assert_eq!(
        collector_nonce(&secret(), &collect, "GET", "/a%2Fb/c?x=~&y=%20z", NOW).as_deref(),
        Some(NONCE)
    );
    assert_eq!(
        collector_nonce(
            &secret(),
            &format!(" {collect}\n"),
            "GET",
            "/a%2Fb/c?x=~&y=%20z",
            NOW
        )
        .as_deref(),
        Some(NONCE)
    );
    assert_eq!(
        collector_nonce(&secret(), &collect, "GET", "/other", NOW),
        None
    );
    assert_eq!(
        collector_nonce(&secret(), &collect, "POST", "/a%2Fb/c?x=~&y=%20z", NOW),
        None
    );
    assert_eq!(
        collector_nonce(
            &Secret::new("sbsec_other"),
            &collect,
            "GET",
            "/a%2Fb/c?x=~&y=%20z",
            NOW
        ),
        None
    );

    let probe = probe_header(&secret(), NOW, NONCE);
    assert_eq!(
        probe,
        format!(
            "t={NOW},n={NONCE},v1=d071175ad983014d41b19dc10bfed7966e3db2750e84c8ace98b34f799f54686"
        )
    );
    assert_eq!(probe_nonce(&secret(), &probe, NOW).as_deref(), Some(NONCE));
    // One is never taken for the other.
    assert_eq!(probe_nonce(&secret(), &collect, NOW), None);
    assert_eq!(collector_nonce(&secret(), &probe, "GET", "/", NOW), None);
}

#[test]
fn collect_and_probe_values_are_good_for_two_minutes_either_way() {
    let value = probe_header(&secret(), NOW, NONCE);
    assert!(probe_nonce(&secret(), &value, NOW + 120).is_some());
    assert!(probe_nonce(&secret(), &value, NOW - 120).is_some());
    assert!(probe_nonce(&secret(), &value, NOW + 121).is_none());
    assert!(probe_nonce(&secret(), &value, NOW - 121).is_none());
}

#[test]
fn malformed_collect_values_are_refused() {
    let mac = "0".repeat(64);
    for value in [
        String::new(),
        format!("t=,n={NONCE},v1={mac}"),
        format!("t=1792756800123456,n={NONCE},v1={mac}"),
        format!("t={NOW},n={},v1={mac}", "A".repeat(32)),
        format!("t={NOW},n={},v1={mac}", "a".repeat(31)),
        format!("t={NOW},n={NONCE},v1={}", "0".repeat(63)),
        format!("n={NONCE},t={NOW},v1={mac}"),
    ] {
        assert_eq!(probe_nonce(&secret(), &value, NOW), None, "{value:?}");
    }
}

#[test]
fn a_target_has_one_encoding() {
    for (given, canonical) in [
        ("/a", "/a"),
        ("/%41", "/A"),
        ("/%7Efoo", "/~foo"),
        ("/it's", "/it%27s"),
        ("/a;b=c", "/a%3Bb%3Dc"),
        ("/caf\u{e9}", "/caf%C3%A9"),
        ("/a%2fb", "/a%2Fb"),
        ("/a?x=1&y=%7e", "/a?x=1&y=~"),
        ("/a?x=1%26y", "/a?x=1%26y"),
        ("/%zz", "/%25zz"),
        ("/a%4", "/a%254"),
        ("/a?", "/a?"),
    ] {
        assert_eq!(canonical_target(given), canonical, "{given}");
    }
}

#[test]
fn keys_never_show_their_secret() {
    let site = parse_site_key("sbk_8f14e45fceea467a95751e2a5e4c8a01_3eeb078b24345866e15397844ac08818b439ba8b9e71f66e18addd3555721c7b").unwrap();
    let install = parse_install_key("sbi_6f1c2b3a4d5e4f608a7b9c0d1e2f3a4b_5b9e2f0c7a1d4e8b3c6f9a2d5e8b1c4f7a0d3e6b9c2f5a8d1e4b7c0f3a6d9e2b").unwrap();
    for shown in [
        format!("{site:?}"),
        format!("{install:?}"),
        format!("{:?}", site.secret),
    ] {
        assert!(
            !shown.contains("3eeb078b") && !shown.contains("5b9e2f0c"),
            "{shown}"
        );
    }
}

#[test]
fn key_versions_accept_pending_and_previous_inside_their_window() {
    let versions = KeyVersions {
        current: 3,
        pending: Some(4),
        previous: Some(2),
        previous_until: Some(1000),
        previous_leaked: false,
    };
    assert_eq!(versions.accepted(999), vec![3, 4, 2]);
    assert_eq!(
        versions.accepted(1000),
        vec![3, 4],
        "the window ends at its time"
    );
    assert_eq!(KeyVersions::new(1).accepted(0), vec![1]);
    let no_end = KeyVersions {
        previous_until: None,
        ..versions
    };
    assert_eq!(no_end.accepted(0), vec![3, 4]);
}

#[test]
fn a_key_replaced_after_a_leak_is_not_trusted_for_what_visitors_bring() {
    let leaked = KeyVersions {
        current: 3,
        pending: None,
        previous: Some(2),
        previous_until: Some(1000),
        previous_leaked: true,
    };
    assert_eq!(
        leaked.accepted(10),
        vec![3, 2],
        "its own gate's calls may still use it"
    );
    assert_eq!(leaked.trusted(10), vec![3]);
    let scheduled = KeyVersions {
        previous_leaked: false,
        ..leaked
    };
    assert_eq!(scheduled.trusted(10), vec![3, 2]);
}

#[test]
fn the_version_a_call_was_signed_with_is_found() {
    let secret_for = |version: u32| Secret::new(format!("sbsec_v{version}"));
    let versions = KeyVersions {
        current: 3,
        pending: Some(4),
        previous: Some(2),
        previous_until: Some(i64::try_from(NOW).unwrap() + 100),
        previous_leaked: false,
    };
    let now = i64::try_from(NOW).unwrap();
    for version in [2, 3, 4] {
        let signed = sign(&secret_for(version), "POST", "/p", b"x", NOW);
        let c = SignedCall {
            timestamp: &signed.timestamp,
            signature: &signed.signature,
            method: "POST",
            path: "/p",
            body: b"x",
        };
        assert_eq!(versions.verifying_version(now, secret_for, &c), Ok(version));
    }
    let old = sign(&secret_for(1), "POST", "/p", b"x", NOW);
    let c = SignedCall {
        timestamp: &old.timestamp,
        signature: &old.signature,
        method: "POST",
        path: "/p",
        body: b"x",
    };
    assert_eq!(
        versions.verifying_version(now, secret_for, &c),
        Err(SignatureError::Mismatch)
    );
    // Once the previous version's window is over, its signature no longer verifies.
    let previous = sign(&secret_for(2), "POST", "/p", b"x", NOW);
    let c = SignedCall {
        timestamp: &previous.timestamp,
        signature: &previous.signature,
        method: "POST",
        path: "/p",
        body: b"x",
    };
    assert_eq!(
        versions.verifying_version(now + 100, secret_for, &c),
        Err(SignatureError::Mismatch)
    );
    let stale = SignedCall {
        timestamp: "1",
        ..c
    };
    assert_eq!(
        versions.verifying_version(now, secret_for, &stale),
        Err(SignatureError::OutsideWindow)
    );
}

#[test]
fn the_decide_and_settle_bodies_ignore_fields_they_do_not_know_and_round_trip() {
    let document = json!({
        "request": {"method": "GET", "scheme": "https", "path": "/", "future": 1},
        "client_ip": null,
        "headers": [["user-agent", "x"]],
        "cookies": {},
        "credentials": false,
        "something_new": {"a": 1},
        "delivery": {"status": 200, "size": 2, "sha256": Delivery::of(200, b"ok").sha256, "extra": true}
    });
    let decide = DecideBody::read(&document).unwrap();
    assert_eq!(
        decide.headers,
        vec![("user-agent".to_owned(), "x".to_owned())]
    );
    assert_eq!(decide.client_ip, None);
    let settle = SettleBody::read(&document).unwrap();
    assert_eq!(settle.delivery, Delivery::of(200, b"ok"));
    assert_eq!(
        serde_json::to_value(&settle.decide).unwrap(),
        serde_json::to_value(&decide).unwrap()
    );
    let written = serde_json::to_value(&settle).unwrap();
    assert_eq!(written["delivery"]["size"], 2);
    assert_eq!(written["request"]["path"], "/");
    assert!(
        written["request"].get("host").is_none(),
        "left out without an install key"
    );
    assert!(written.get("edge").is_none());
}

#[test]
fn a_delivery_is_the_status_size_and_hash_of_the_held_answer() {
    let delivery = Delivery::of(200, b"");
    assert_eq!(
        delivery.sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(delivery.size, 0);
}

#[test]
fn the_enroll_request_leaves_out_what_it_does_not_have() {
    let plain = EnrollRequest {
        host: "example.com".into(),
        nonce: NONCE.into(),
        source: None,
        domains: None,
    };
    assert_eq!(
        serde_json::to_value(&plain).unwrap(),
        json!({"host": "example.com", "nonce": NONCE})
    );
    let listed = EnrollRequest {
        source: Some(Source::Domain),
        domains: Some(vec!["a.com".into()]),
        ..plain
    };
    assert_eq!(
        serde_json::to_value(&listed).unwrap(),
        json!({"host": "example.com", "nonce": NONCE, "source": "domain", "domains": ["a.com"]})
    );
    let read: EnrollRequest =
        serde_json::from_value(json!({"host": "h", "nonce": NONCE, "source": "request", "x": 1}))
            .unwrap();
    assert_eq!(read.source, Some(Source::Request));
}

#[test]
fn an_enroll_answer_with_a_known_status_is_readable_and_ignores_the_rest() {
    let answer = read_enroll_answer(
        &json!({"status": "waiting", "retry_seconds": 5, "reason": "add it?", "new": 1}),
    )
    .unwrap();
    assert_eq!(answer.status, EnrollStatus::Waiting);
    assert_eq!(answer.ask_again_seconds, 30);
    assert_eq!(answer.reason.as_deref(), Some("add it?"));
    assert_eq!(
        read_enroll_answer(&json!({"status": "bogus"})).err(),
        Some(DocumentError::UnknownStatus)
    );
    assert_eq!(
        read_enroll_answer(&json!([])).err(),
        Some(DocumentError::NotAnObject)
    );
}

#[test]
fn answers_written_by_the_server_are_read_back() {
    for document in [
        json!({"action": "pass"}),
        json!({"action": "pass", "response_headers": {"payment-response": "e30="}, "settle_after": {"max_bytes": 100}, "capture": {"token": "t", "max_bytes": 5}, "remember": {"seconds": 60}}),
        json!({"action": "respond", "status": 402, "headers": {"content-type": "application/json"}, "body": "{}"}),
        json!({"action": "unknown_payment", "retry_after": 30}),
    ] {
        let read = read_answer(200, &document).unwrap();
        assert_eq!(read.to_json(), document);
        assert_eq!(
            read_answer(200, &read.to_json()).unwrap().to_json(),
            document
        );
    }
    assert_eq!(
        read_answer(200, &json!({"action": "pass", "future": [1]}))
            .unwrap()
            .to_json(),
        json!({"action": "pass"})
    );
    assert_eq!(
        read_answer(500, &json!({"action": "pass"})).err(),
        Some(DocumentError::BadStatus)
    );
}

#[test]
fn nothing_that_carries_a_secret_shows_it_in_debug() {
    let signed = sign(&secret(), "POST", "/p", b"", NOW);
    let hex = signed.signature.trim_start_matches("v2=").to_owned();
    let headers = vec![
        ("payment-signature".to_owned(), "PAYTOKEN".to_owned()),
        ("cookie".to_owned(), "stilebase_pass=COOKIEVALUE".to_owned()),
    ];
    let request = stilebase_protocol::decide::VisitorRequest {
        method: "GET",
        scheme: "https",
        path: "/",
        client_ip: None,
        headers: &headers,
        edge: None,
        host: None,
    };
    let settings = stilebase_protocol::settings::Settings::read(&json!({
        "settings_version": 1, "enabled": true, "forward_cookies": ["stilebase_pass"]
    }))
    .unwrap();
    let body = stilebase_protocol::decide::decide_body(&request, &settings, true);
    let call = SignedCall {
        timestamp: &signed.timestamp,
        signature: &signed.signature,
        method: "POST",
        path: "/p",
        body: b"",
    };
    let capture = read_answer(
        200,
        &json!({"action": "pass", "capture": {"token": "CAPTURETOKEN", "max_bytes": 5}}),
    )
    .unwrap();
    for shown in [
        format!("{signed:?}"),
        format!("{call:?}"),
        format!("{request:?}"),
        format!("{body:?}"),
        format!(
            "{:?}",
            SettleBody {
                decide: body.clone(),
                delivery: Delivery::of(200, b"")
            }
        ),
        format!("{capture:?}"),
    ] {
        for secret in [hex.as_str(), "PAYTOKEN", "COOKIEVALUE", "CAPTURETOKEN"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}
