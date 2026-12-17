//! Properties over arbitrary input: nothing panics, whatever a visitor or a server sends; what is signed verifies and
//! nothing else does; the target's encoding is one; a secret never shows in `Debug`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use proptest::prelude::*;
use serde_json::{Map, Number, Value};
use stilebase_protocol::address::{bare_domain, normalize_host, normalize_ip};
use stilebase_protocol::answer::read_answer;
use stilebase_protocol::challenge::{
    challenge_answer, challenge_signature, proof_answer, PROOF_PATH,
};
use stilebase_protocol::decide::{decide_body, Edge, VisitorRequest};
use stilebase_protocol::enroll::read_enroll_answer;
use stilebase_protocol::error::SignatureError;
use stilebase_protocol::headers::is_acceptable;
use stilebase_protocol::keys::{parse_install_key, parse_site_key, Secret};
use stilebase_protocol::marks::{canonical_target, collect_header, probe_header};
use stilebase_protocol::rotation::KeyVersions;
use stilebase_protocol::settings::Settings;
use stilebase_protocol::signing::{sign, verify, SignedCall, TOLERANCE_SECONDS};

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

/// Any JSON value, a few levels deep, with the numbers that trip readers up.
fn json() -> impl Strategy<Value = Value> {
    let number = prop_oneof![
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<f64>().prop_map(|f| Number::from_f64(f).map_or(Value::Null, Value::Number)),
        Just(Value::from(0.0)),
        Just(Value::from(-0.0)),
        Just(Value::from(1e300)),
        Just(Value::from(9_007_199_254_740_993.0)),
    ];
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        number,
        ".{0,12}".prop_map(Value::String),
        prop_oneof![
            Just("pass"),
            Just("respond"),
            Just("unknown_payment"),
            Just("ready"),
            Just("waiting")
        ]
        .prop_map(|s| Value::String(s.to_owned())),
    ];
    let keys = prop_oneof![
        Just("action"),
        Just("status"),
        Just("headers"),
        Just("body"),
        Just("response_headers"),
        Just("settle_after"),
        Just("max_bytes"),
        Just("capture"),
        Just("token"),
        Just("remember"),
        Just("seconds"),
        Just("retry_after"),
        Just("settings_version"),
        Just("enabled"),
        Just("refresh_seconds"),
        Just("breaker"),
        Just("remember_by"),
        Just("skip_paths"),
        Just("retry_seconds"),
        Just("primary"),
        Just("sites"),
        Just("host"),
        Just("gateway_id"),
        Just("site_key"),
    ]
    .prop_map(str::to_owned);
    leaf.prop_recursive(4, 64, 8, move |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::vec((keys.clone(), inner), 0..8)
                .prop_map(|pairs| Value::Object(pairs.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

fn hex64() -> impl Strategy<Value = String> {
    "[0-9a-f]{64}"
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn documents_never_panic(document in json(), status in any::<u16>()) {
        let _ = read_answer(status, &document);
        let _ = read_answer(200, &document);
        let _ = Settings::read(&document);
        let _ = read_enroll_answer(&document);
    }

    #[test]
    fn strings_never_panic(text in "\\PC{0,80}", other in ".{0,40}") {
        let _ = parse_site_key(&text);
        let _ = parse_install_key(&text);
        let _ = normalize_ip(Some(&text));
        let _ = normalize_host(&text);
        let _ = bare_domain(&text);
        let _ = canonical_target(&text);
        let _ = is_acceptable(&text, &other);
        let secret = Secret::new(other.clone());
        let _ = collector_nonce(&secret, &text, &other, &text, u64::MAX);
        let _ = probe_nonce(&secret, &text, 0);
        let _ = proof_answer(&secret, &other, "GET", &format!("{PROOF_PATH}?{text}"));
        let _ = proof_answer(&secret, &other, &text, &text);
    }

    #[test]
    fn verify_never_panics(timestamp in "[0-9+\\- ]{0,25}|\\PC{0,25}", signature in "v2=[0-9a-fA-F]{60,68}|\\PC{0,70}", now in any::<u64>()) {
        let call = SignedCall { timestamp: &timestamp, signature: &signature, method: "POST", path: "/", body: b"" };
        let _ = verify(&Secret::new("s"), &call, now);
        let versions = KeyVersions { current: 1, pending: Some(2), previous: Some(0), previous_until: Some(i64::MAX), previous_leaked: true };
        let _ = versions.verifying_version(i64::MIN, |v| Secret::new(v.to_string()), &call);
        let _ = versions.verifying_version(i64::MAX, |v| Secret::new(v.to_string()), &call);
    }

    #[test]
    fn decide_bodies_never_panic(
        method in "\\PC{0,10}",
        path in "\\PC{0,40}",
        headers in prop::collection::vec(("\\PC{0,12}", "\\PC{0,30}"), 0..120),
        ip in prop::option::of("\\PC{0,30}"),
    ) {
        let settings = Settings::read(&serde_json::json!({"settings_version": 1, "enabled": true, "forward_cookies": ["a", ""], "strip_headers": ["X-A"]})).unwrap();
        let edge = Edge::default();
        let request = VisitorRequest { method: &method, scheme: &method, path: &path, client_ip: ip.as_deref(), headers: &headers, edge: Some(&edge), host: Some(&path) };
        let body = decide_body(&request, &settings, false);
        prop_assert!(body.headers.len() <= 100);
        prop_assert!(body.request.path.starts_with('/'));
        prop_assert!(body.headers.iter().all(|(n, _)| n != "cookie" && n != "authorization" && n != "proxy-authorization"));
    }

    #[test]
    fn what_is_signed_verifies_within_five_minutes_and_not_after(
        secret in "\\PC{0,100}",
        method in "[A-Za-z]{1,8}",
        path in "\\PC{0,60}",
        body in prop::collection::vec(any::<u8>(), 0..300),
        at in 0u64..=4_102_444_800,
        skew in 0u64..=TOLERANCE_SECONDS,
    ) {
        let secret = Secret::new(secret);
        let signed = sign(&secret, &method, &path, &body, at);
        let call = SignedCall { timestamp: &signed.timestamp, signature: &signed.signature, method: &method, path: &path, body: &body };
        prop_assert_eq!(verify(&secret, &call, at + skew), Ok(()));
        prop_assert_eq!(verify(&secret, &call, at.saturating_sub(skew)), Ok(()));
        prop_assert_eq!(verify(&secret, &call, at + TOLERANCE_SECONDS + 1), Err(SignatureError::OutsideWindow));
        let lowered = SignedCall { method: &method.to_ascii_lowercase(), ..call };
        prop_assert_eq!(verify(&secret, &lowered, at), Ok(()), "the method is signed upper-case");
        let mut other = body.clone();
        other.push(0);
        prop_assert_eq!(verify(&secret, &SignedCall { body: &other, ..call }, at), Err(SignatureError::Mismatch));
        let upper = signed.signature.to_uppercase().replacen("V2=", "v2=", 1);
        if upper != signed.signature {
            prop_assert_eq!(verify(&secret, &SignedCall { signature: &upper, ..call }, at), Err(SignatureError::MalformedSignature));
        }
    }

    #[test]
    fn a_target_has_one_encoding_whatever_it_is(target in "\\PC{0,60}|[/?&=%a-fA-F0-9~._\\- ]{0,40}") {
        let once = canonical_target(&target);
        prop_assert_eq!(canonical_target(&once), once.clone(), "canonical_target is idempotent");
        prop_assert!(once.bytes().all(|b| b.is_ascii_graphic()), "only printable ASCII: {}", once);
    }

    #[test]
    fn a_collect_header_verifies_for_its_request_and_its_re_encodings(
        target in "/[a-zA-Z0-9 ~%/._\\-\u{e9}\u{2603}]{0,30}(\\?[a-z=&%0-9]{0,20})?",
        nonce in "[0-9a-f]{32}",
        hex in hex64(),
        at in 0u64..=999_999_999_999,
    ) {
        let secret = Secret::new(format!("sbsec_{hex}"));
        let value = collect_header(&secret, "get", &target, at, &nonce);
        prop_assert_eq!(collector_nonce(&secret, &value, "GET", &target, at + 120), Some(nonce.clone()));
        prop_assert_eq!(collector_nonce(&secret, &value, "GET", &canonical_target(&target), at), Some(nonce.clone()));
        prop_assert_eq!(collector_nonce(&secret, &value, "GET", &target, at + 121), None);
        prop_assert_eq!(collector_nonce(&secret, &value, "HEAD", &target, at), None);
        prop_assert_eq!(probe_nonce(&secret, &value, at), None, "a collect value is never a probe");
        let probe = probe_header(&secret, at, &nonce);
        prop_assert_eq!(collector_nonce(&secret, &probe, "GET", "/", at), None, "a probe value is never a collect");
    }

    #[test]
    fn any_valid_challenge_is_answered_and_a_wrong_one_is_not(
        nonce in "[A-Za-z0-9_\\-]{1,128}",
        host in "[a-z0-9.\\-]{1,30}",
        hex in hex64(),
    ) {
        let secret = Secret::new(format!("sbisec_{hex}"));
        let s = challenge_signature(&secret, &host, &nonce);
        let path = format!("{PROOF_PATH}?n={nonce}&s={s}");
        let expected = format!("stilebase-verify={}", challenge_answer(&secret, &host, &nonce));
        prop_assert_eq!(proof_answer(&secret, &host, "GET", &path), Some(expected));
        let other = format!("{host}x");
        prop_assert_eq!(proof_answer(&secret, &other, "GET", &path), None);
    }

    #[test]
    fn secrets_never_show_in_debug(hex in hex64(), id in "[0-9a-f]{32}") {
        let site = parse_site_key(&format!("sbk_{id}_{hex}")).unwrap();
        let install = parse_install_key(&format!("sbi_{id}_{hex}")).unwrap();
        for shown in [format!("{site:?}"), format!("{install:?}"), format!("{:?}", site.secret), format!("{site:#?}"), format!("{:?}", Some(&install))] {
            prop_assert!(!shown.contains(&hex), "{}", shown);
        }
    }
}
