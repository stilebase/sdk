//! Runs `conformance/vectors.json`, the cases every gate and Stilebase agree on (the TypeScript and Python
//! SDKs run the same file). The sections that describe a gate's own behaviour rather than a wire piece (remember
//! keys, skipped paths, the address in a header, `answers_sent`, `proxy_answers`) belong to the gate, not this crate.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::{json, Value};
use stilebase_protocol::address::{bare_domain, normalize_host, normalize_ip};
use stilebase_protocol::answer::{read_answer, DecideAnswer};
use stilebase_protocol::challenge::{
    challenge_answer, challenge_signature, proof_answer, PROOF_PATH,
};
use stilebase_protocol::decide::{decide_body, Edge, VisitorRequest};
use stilebase_protocol::enroll::read_enroll_answer;
use stilebase_protocol::keys::{parse_install_key, parse_site_key, Secret};
use stilebase_protocol::settings::Settings;
use stilebase_protocol::signing::{canonical_string, sign, verify, SignedCall};

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../conformance/vectors.json")).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

/// A section's cases; a section with none would run nothing and pass, so it fails instead.
fn cases(section: &Value) -> &Vec<Value> {
    let list = section
        .as_array()
        .or_else(|| section["cases"].as_array())
        .unwrap();
    assert_ne!(list.len(), 0, "no cases");
    list
}

#[test]
fn signing_canonical_string_and_headers() {
    let v = vectors();
    for case in cases(&v["signing"]) {
        let secret = Secret::new(text(&case["secret"]));
        let body = text(&case["body"]).as_bytes();
        let timestamp = case["timestamp"].as_u64().unwrap();
        let (method, path) = (text(&case["method"]), text(&case["path"]));
        assert_eq!(
            canonical_string(timestamp, method, path, body),
            text(&case["canonical"])
        );
        let signed = sign(&secret, method, path, body, timestamp);
        assert_eq!(
            signed.timestamp,
            text(&case["headers"]["Stilebase-Timestamp"])
        );
        assert_eq!(
            signed.signature,
            text(&case["headers"]["Stilebase-Signature"])
        );
        let call = SignedCall {
            timestamp: &signed.timestamp,
            signature: &signed.signature,
            method,
            path,
            body,
        };
        assert_eq!(verify(&secret, &call, timestamp), Ok(()));
    }
}

#[test]
fn site_keys() {
    let v = vectors();
    for case in cases(&v["site_keys"]["valid"]) {
        let key = parse_site_key(text(&case["key"])).unwrap();
        assert_eq!(key.gateway_id, text(&case["gateway_id"]));
        assert_eq!(key.secret.expose(), text(&case["secret"]));
    }
    for key in cases(&v["site_keys"]["invalid"]) {
        assert!(parse_site_key(text(key)).is_err(), "{key}");
    }
}

#[test]
fn install_keys() {
    let v = vectors();
    for case in cases(&v["install_keys"]["valid"]) {
        let key = parse_install_key(text(&case["key"])).unwrap();
        assert_eq!(key.key_id, text(&case["key_id"]));
        assert_eq!(key.secret.expose(), text(&case["secret"]));
    }
    for key in cases(&v["install_keys"]["invalid"]) {
        assert!(parse_install_key(text(key)).is_err(), "{key}");
    }
}

#[test]
fn client_ips() {
    let v = vectors();
    for case in cases(&v["client_ips"]) {
        let expected = case["normalized"].as_str();
        assert_eq!(
            normalize_ip(Some(text(&case["ip"]))).as_deref(),
            expected,
            "{case}"
        );
    }
    assert_eq!(normalize_ip(None), None);
}

#[test]
fn install_hosts() {
    let v = vectors();
    for case in cases(&v["install_hosts"]["from_request"]) {
        assert_eq!(
            normalize_host(text(&case["host"])),
            text(&case["reported"]),
            "{case}"
        );
    }
    let setting = &v["install_hosts"]["domain_setting"];
    for case in cases(&setting["valid"]) {
        assert_eq!(
            bare_domain(text(&case["value"])).as_deref(),
            Some(text(&case["reported"]))
        );
    }
    for value in cases(&setting["invalid"]) {
        assert_eq!(bare_domain(text(value)), None, "{value}");
    }
}

#[test]
fn challenges_are_answered_or_passed_to_the_site() {
    let v = vectors();
    for case in cases(&v["challenges"]["answered"]) {
        let secret = Secret::new(text(&case["secret"]));
        let (host, n, s) = (text(&case["host"]), text(&case["n"]), text(&case["s"]));
        assert_eq!(challenge_signature(&secret, host, n), s);
        assert_eq!(
            format!("stilebase-verify={}", challenge_answer(&secret, host, n)),
            text(&case["body"])
        );
        let path = format!("{PROOF_PATH}?n={n}&s={s}");
        assert_eq!(
            proof_answer(&secret, host, "GET", &path).as_deref(),
            Some(text(&case["body"]))
        );
        assert_eq!(
            proof_answer(&secret, host, "HEAD", &path).as_deref(),
            Some(text(&case["body"]))
        );
        assert_eq!(proof_answer(&secret, host, "POST", &path), None);
    }
    let secret = Secret::new(text(&v["install_keys"]["valid"][0]["secret"]));
    for case in cases(&v["challenges"]["passed_to_site"]) {
        let query = text(&case["query"]);
        let path = if query.is_empty() {
            PROOF_PATH.to_owned()
        } else {
            format!("{PROOF_PATH}?{query}")
        };
        assert_eq!(
            proof_answer(&secret, text(&case["host"]), "GET", &path),
            None,
            "{}",
            case["why"]
        );
    }
}

fn settings_example() -> Settings {
    let document: Value =
        serde_json::from_str(include_str!("../../conformance/settings.example.json")).unwrap();
    Settings::read(&document).unwrap()
}

#[test]
fn settings_are_read_with_their_defaults() {
    let v = vectors();
    for case in cases(&v["settings"]) {
        let read = Settings::read(&case["body"]).map(|s| serde_json::to_value(s).unwrap());
        let expected = if case["read"].is_null() {
            None
        } else {
            Some(case["read"].clone())
        };
        assert_eq!(read, expected, "{}", case["name"]);
    }
}

#[test]
fn the_example_settings_are_read_whole() {
    let example: Value =
        serde_json::from_str(include_str!("../../conformance/settings.example.json")).unwrap();
    assert_eq!(serde_json::to_value(settings_example()).unwrap(), example);
}

#[test]
fn decide_bodies() {
    let v = vectors();
    let settings = settings_example();
    for case in cases(&v["decide_bodies"]) {
        let given = &case["request"];
        let headers: Vec<(String, String)> = given["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (text(&h[0]).to_owned(), text(&h[1]).to_owned()))
            .collect();
        let edge = given.get("edge").map(|e| Edge {
            asn: e["asn"].as_u64(),
            http_protocol: e["http_protocol"].as_str().map(str::to_owned),
        });
        let request = VisitorRequest {
            method: text(&given["method"]),
            scheme: text(&given["scheme"]),
            path: text(&given["path"]),
            client_ip: given["client_ip"].as_str(),
            headers: &headers,
            edge: edge.as_ref(),
            host: None,
        };
        let body = decide_body(
            &request,
            &settings,
            given["assume_https"].as_bool().unwrap(),
        );
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            case["body"],
            "{}",
            case["name"]
        );
        // What a reader gets back is what the gate sent.
        let again = stilebase_protocol::decide::DecideBody::read(&case["body"]).unwrap();
        assert_eq!(
            serde_json::to_value(&again).unwrap(),
            serde_json::to_value(&body).unwrap(),
            "{}",
            case["name"]
        );
    }
}

/// What a gate does with an answer, as the vectors name it.
fn outcome(
    read: &Result<DecideAnswer, stilebase_protocol::error::DocumentError>,
    with_payment: bool,
) -> &'static str {
    match read {
        Ok(DecideAnswer::Pass(pass)) if pass.settle_after.is_some() => "settle_after",
        Ok(DecideAnswer::Respond(_)) => "respond",
        Ok(DecideAnswer::UnknownPayment { .. }) => "unknown_payment",
        Err(_) if with_payment => "unknown_payment",
        Ok(DecideAnswer::Pass(_)) | Err(_) => "pass",
    }
}

#[test]
fn answers_are_read_as_the_gates_read_them() {
    let v = vectors();
    for case in cases(&v["answers"]) {
        let name = text(&case["name"]);
        let read = read_answer(
            u16::try_from(case["http_status"].as_u64().unwrap()).unwrap(),
            &case["body"],
        );
        assert_eq!(outcome(&read, false), text(&case["no_payment"]), "{name}");
        assert_eq!(outcome(&read, true), text(&case["with_payment"]), "{name}");
        match &read {
            Ok(DecideAnswer::Pass(pass)) => {
                if let Some(expected) = case.get("remember_seconds") {
                    assert_eq!(pass.remember_seconds, expected.as_u64(), "{name}");
                }
                if let Some(expected) = case.get("response_headers") {
                    assert_eq!(json!(pass.response_headers), *expected, "{name}");
                }
                if let Some(expected) = case.get("capture") {
                    let got = pass
                        .capture
                        .as_ref()
                        .map(|c| json!({"token": c.token, "max_bytes": c.max_bytes}));
                    assert_eq!(got.unwrap_or(Value::Null), *expected, "{name}");
                }
            }
            Ok(DecideAnswer::Respond(respond)) => {
                if let Some(expected) = case.get("respond") {
                    assert_eq!(
                        u64::from(respond.status),
                        expected["status"].as_u64().unwrap(),
                        "{name}"
                    );
                    assert_eq!(respond.body, text(&expected["body"]), "{name}");
                }
                if let Some(expected) = case.get("headers") {
                    // The gate adds `cache-control: no-store` to its own answers (SPEC.md section 10).
                    let mut headers: serde_json::Map<String, Value> = respond
                        .headers
                        .iter()
                        .map(|(k, v)| (k.to_lowercase(), json!(v)))
                        .collect();
                    headers.insert("cache-control".into(), json!("no-store"));
                    assert_eq!(Value::Object(headers), *expected, "{name}");
                }
            }
            Ok(DecideAnswer::UnknownPayment { retry_after }) => {
                if let Some(expected) = case.get("retry_after") {
                    assert_eq!(Some(*retry_after), expected.as_u64(), "{name}");
                }
            }
            Err(_) => {}
        }
    }
}

#[test]
fn enroll_answers() {
    let v = vectors();
    for case in cases(&v["enroll_answers"]) {
        let (site_key, ask_again) = match read_enroll_answer(&case["answer"]) {
            Ok(answer) => (answer.primary.map(|p| p.site_key), answer.ask_again_seconds),
            Err(_) => (None, 60),
        };
        assert_eq!(
            site_key.as_deref(),
            case["site_key"].as_str(),
            "{}",
            case["answer"]
        );
        assert_eq!(
            ask_again,
            case["ask_again_seconds"].as_u64().unwrap(),
            "{}",
            case["answer"]
        );
    }
}

#[test]
fn enroll_sites_name_only_each_listed_domains_own_entry() {
    let v = vectors();
    for case in cases(&v["enroll_sites"]) {
        let mut named = serde_json::Map::new();
        if let Ok(answer) = read_enroll_answer(&case["answer"]) {
            for domain in case["domains"].as_array().unwrap() {
                if let Some(site) = answer.site_for(text(domain)) {
                    named.insert(text(domain).to_owned(), json!(site.gateway_id));
                }
            }
        }
        assert_eq!(Value::Object(named), case["sites"], "{}", case["why"]);
    }
}
