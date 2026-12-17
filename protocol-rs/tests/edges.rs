//! Edges of the signed headers and the target's encoding, checked against reference values for the same inputs
//! (recorded here), and the places a secret could leak.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::json;
use stilebase_protocol::challenge::{challenge_signature, proof_answer, PROOF_PATH};
use stilebase_protocol::enroll::read_enroll_answer;
use stilebase_protocol::error::SignatureError;
use stilebase_protocol::keys::Secret;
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

const SECRET: &str = "sbsec_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NOW: u64 = 1_792_756_800;
const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn secret() -> Secret {
    Secret::new(SECRET)
}

fn check(timestamp: &str, signature: &str, now: u64) -> Result<(), SignatureError> {
    verify(
        &secret(),
        &SignedCall {
            timestamp,
            signature,
            method: "POST",
            path: "/x",
            body: b"{}",
        },
        now,
    )
}

#[test]
fn timestamps_at_the_windows_edges_and_beyond() {
    let at = |t: u64| sign(&secret(), "POST", "/x", b"{}", t).signature;
    for (sent, now, expected) in [
        (NOW, NOW + 300, Ok(())),
        (NOW, NOW - 300, Ok(())),
        (NOW, NOW + 301, Err(SignatureError::OutsideWindow)),
        (NOW, NOW - 301, Err(SignatureError::OutsideWindow)),
        (300, 0, Ok(())),
        (301, 0, Err(SignatureError::OutsideWindow)),
        (0, 300, Ok(())),
        (u64::MAX, u64::MAX, Ok(())),
        (u64::MAX - 300, u64::MAX, Ok(())),
        (0, u64::MAX, Err(SignatureError::OutsideWindow)),
    ] {
        assert_eq!(
            check(&sent.to_string(), &at(sent), now),
            expected,
            "{sent} at {now}"
        );
    }
}

#[test]
fn a_timestamp_that_is_not_plain_digits_or_overflows_is_malformed() {
    let signature = sign(&secret(), "POST", "/x", b"{}", NOW).signature;
    for timestamp in [
        "",
        " 1792756800",
        "1792756800 ",
        "+1792756800",
        "-1792756800",
        "-0",
        "1.7927568e9",
        "1792756800.0",
        "0x6ad9a500",
        "18446744073709551616",
        "99999999999999999999999999",
        "\u{0661}\u{0667}\u{0669}\u{0662}\u{0667}\u{0665}\u{0666}\u{0668}\u{0660}\u{0660}",
    ] {
        assert_eq!(
            check(timestamp, &signature, NOW),
            Err(SignatureError::MalformedTimestamp),
            "{timestamp:?}"
        );
    }
}

/// The timestamp is read as a number and signed in its plain decimal form, so leading zeros verify too.
#[test]
fn leading_zeros_in_the_timestamp_verify() {
    let signature = sign(&secret(), "POST", "/x", b"{}", NOW).signature;
    assert_eq!(check("0001792756800", &signature, NOW), Ok(()));
}

#[test]
fn a_signature_is_v2_and_sixty_four_lowercase_hex_only() {
    let good = sign(&secret(), "POST", "/x", b"{}", NOW).signature;
    let hex = good.strip_prefix("v2=").unwrap();
    assert_eq!(check(&NOW.to_string(), &good, NOW), Ok(()));
    for signature in [
        String::new(),
        format!("v2={}", hex.to_uppercase()),
        format!("V2={hex}"),
        format!("v2={}", &hex[..63]),
        format!("v2={hex}0"),
        format!("v1={hex}"),
        format!("v1={hex},v2={hex}"),
        format!("v2={hex},v1={hex}"),
        format!("v2={hex} v2={hex}"),
        format!(" v2={hex}"),
        format!("v2={hex} "),
        format!("v2={hex}\n"),
        format!("v2= {hex}"),
        format!("v2=={hex}"),
        format!("v2={}", "g".repeat(64)),
        format!("v2={}", "\u{e9}".repeat(32)),
    ] {
        assert_eq!(
            check(&NOW.to_string(), &signature, NOW),
            Err(SignatureError::MalformedSignature),
            "{signature:?}"
        );
    }
}

/// `canonical_target` against reference encodings, on the inputs where encoders differ.
#[test]
fn targets_are_encoded_in_one_canonical_form() {
    for (target, server) in [
        ("/caf\u{e9}", "/caf%C3%A9"),
        ("/a%2fb", "/a%2Fb"),
        ("/a%2Fb", "/a%2Fb"),
        ("/%7e", "/~"),
        ("/%7E", "/~"),
        ("/~", "/~"),
        ("/a b", "/a%20b"),
        ("/a+b", "/a%2Bb"),
        ("/a?b=c d", "/a?b=c%20d"),
        ("/a?x=%3D&y==", "/a?x=%3D&y=="),
        ("/a?%26=1", "/a?%26=1"),
        ("/%", "/%25"),
        ("/%25", "/%25"),
        ("/%zz", "/%25zz"),
        ("/%4", "/%254"),
        ("/a%4", "/a%254"),
        ("/a#b", "/a%23b"),
        ("/?", "/?"),
        ("/a??b", "/a?%3Fb"),
        ("/a?b?c", "/a?b%3Fc"),
        ("/%C3%A9", "/%C3%A9"),
        ("/%c3%a9", "/%C3%A9"),
        ("", ""),
        ("?", "?"),
        ("/\u{0}", "/%00"),
        ("/%00", "/%00"),
        ("/%FF", "/%FF"),
        ("/a;b=c", "/a%3Bb%3Dc"),
        ("/a%3Bb", "/a%3Bb"),
        ("/a%2F%2f/b", "/a%2F%2F/b"),
        ("/a?q=%2F/", "/a?q=%2F%2F"),
        ("/\u{1F600}?e=\u{1F600}", "/%F0%9F%98%80?e=%F0%9F%98%80"),
        ("/a?b=%41%7e%5F%2d%2E", "/a?b=A~_-."),
        ("/a?x=%%41", "/a?x=%25A"),
    ] {
        assert_eq!(canonical_target(target), server, "{target:?}");
    }
}

/// Reference header values for the same secret, time and nonce.
#[test]
fn collect_and_probe_values_match_the_reference_values() {
    let collect = "t=1792756800,n=0123456789abcdef0123456789abcdef,v1=cae7b22637dca774c96b69c55aa0615aa34ccedb59755c67d18e0464e2cb3022";
    let probe = "t=1792756800,n=0123456789abcdef0123456789abcdef,v1=13a7e6c5b0ee9020247c9b4df010b7105d703c4f1d69b6dc2836081c4aaafb31";
    assert_eq!(
        collect_header(&secret(), "GET", "/caf\u{e9}?q=%C3%BC", NOW, NONCE),
        collect
    );
    assert_eq!(probe_header(&secret(), NOW, NONCE), probe);
    for target in [
        "/caf\u{e9}?q=%C3%BC",
        "/caf%C3%A9?q=%c3%bc",
        "/caf%c3%a9?q=\u{fc}",
        "/%63af\u{e9}?q=\u{fc}",
    ] {
        assert_eq!(
            collector_nonce(&secret(), collect, "GET", target, NOW).as_deref(),
            Some(NONCE),
            "{target:?}"
        );
    }
    for target in [
        "/caf\u{e9}?q=%C3%BC&",
        "/caf\u{e9}/?q=%C3%BC",
        "/caf\u{e9}%3Fq=%C3%BC",
    ] {
        assert_eq!(
            collector_nonce(&secret(), collect, "GET", target, NOW),
            None,
            "{target:?}"
        );
    }
    assert_eq!(probe_nonce(&secret(), probe, NOW).as_deref(), Some(NONCE));
}

#[test]
fn collect_values_with_extra_or_reordered_parts_are_refused() {
    let good = collect_header(&secret(), "GET", "/", NOW, NONCE);
    let mac = good.rsplit_once("v1=").unwrap().1;
    for value in [
        format!("{good},v2={mac}"),
        format!("n={NONCE},t={NOW},v1={mac}"),
        format!("t={NOW},n={NONCE},v1={}", mac.to_uppercase()),
        format!("t={NOW},n={},v1={mac}", NONCE.to_uppercase()),
        format!("t={NOW}0,n={NONCE},v1={mac}"),
        format!("t=1{NOW:0>12},n={NONCE},v1={mac}"),
        format!("t=,n={NONCE},v1={mac}"),
        format!("t={NOW}, n={NONCE},v1={mac}"),
        format!("t={NOW},n={NONCE},v1={mac},"),
    ] {
        assert_eq!(
            collector_nonce(&secret(), &value, "GET", "/", NOW),
            None,
            "{value:?}"
        );
    }
    // Surrounding spaces are trimmed, and the time is read as a number (leading zeros signed away).
    assert_eq!(
        collector_nonce(&secret(), &format!("  {good}\t"), "GET", "/", NOW).as_deref(),
        Some(NONCE)
    );
    assert_eq!(
        collector_nonce(
            &secret(),
            &format!("t=0{NOW},n={NONCE},v1={mac}"),
            "GET",
            "/",
            NOW
        )
        .as_deref(),
        Some(NONCE)
    );
}

/// A key's secret, whatever holds it, never shows in `Debug`: a gate logs what it reads.
#[test]
fn an_enroll_answer_never_shows_its_site_keys_in_debug() {
    let site_key = format!("sbk_8f14e45fceea467a95751e2a5e4c8a01_{HEX}");
    let answer = read_enroll_answer(&json!({
        "status": "ready",
        "gateway_id": "8f14e45f-ceea-467a-9575-1e2a5e4c8a01",
        "site_key": site_key,
        "primary": { "host": "a.com", "gateway_id": "8f14e45f-ceea-467a-9575-1e2a5e4c8a01", "site_key": site_key },
        "sites": [{ "host": "a.com", "gateway_id": "8f14e45f-ceea-467a-9575-1e2a5e4c8a01", "site_key": site_key }],
    }))
    .unwrap();
    assert!(answer.own.is_some() && answer.primary.is_some());
    let shown = format!("{answer:?}");
    assert!(!shown.contains(HEX), "{shown}");
}

/// The first value of a name is read even when it is not UTF-8 once decoded; both SDKs do the same (differential cases).
#[test]
fn the_first_value_of_a_name_is_the_one_read_even_when_it_is_not_utf8() {
    let install = Secret::new(format!("sbisec_{HEX}"));
    let s = challenge_signature(&install, "a.com", "abc");
    for path in [
        format!("{PROOF_PATH}?n=%FF&n=abc&s={s}"),
        format!("{PROOF_PATH}?n=abc&s=%FF&s={s}"),
    ] {
        assert_eq!(
            proof_answer(&install, "a.com", "GET", &path),
            None,
            "{path}"
        );
    }
}
