//! Differential cases: edge inputs (`tests/differential/cases.json`) whose answers from the Python and TypeScript SDKs
//! are recorded in `python.json` and `js.json` (made by `generate.py` and `generate.ts` next to them). The crate must
//! answer every case as both SDKs do, except where a case's `known` says that SDK answers differently. No case
//! leaves the comparison for the crate: where the crate differs, the crate or the case is changed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::{json, Map, Value};
use std::fmt::Write as _;
use stilebase_protocol::address::{bare_domain, normalize_host, normalize_ip};
use stilebase_protocol::answer::{read_answer, DecideAnswer};
use stilebase_protocol::challenge::{challenge_signature, proof_answer};
use stilebase_protocol::decide::{decide_body, Edge, VisitorRequest};
use stilebase_protocol::enroll::{read_enroll_answer, UNREADABLE_RETRY_SECONDS};
use stilebase_protocol::headers::latin1;
use stilebase_protocol::keys::{parse_install_key, parse_site_key, Secret};
use stilebase_protocol::settings::Settings;
use stilebase_protocol::signing::sign;

struct Recorded {
    cases: Value,
    python: Value,
    js: Value,
}

fn recorded() -> Recorded {
    let read = |text: &str| serde_json::from_str::<Value>(text).unwrap();
    Recorded {
        cases: read(include_str!("differential/cases.json")),
        python: read(include_str!("differential/python.json")),
        js: read(include_str!("differential/js.json")),
    }
}

fn text(value: &Value) -> String {
    if let Value::String(s) = value {
        return s.clone();
    }
    let times = usize::try_from(value["times"].as_u64().unwrap()).unwrap();
    value["repeat"].as_str().unwrap().repeat(times) + value["then"].as_str().unwrap_or("")
}

fn nonce(name: &str) -> String {
    name.strip_prefix("nonce")
        .and_then(|n| n.parse::<usize>().ok())
        .map_or_else(|| name.to_owned(), |n| "a".repeat(n))
}

/// The proof's path with `{sig:<nonce>}` (and `{SIG:...}`, `{sigpct:...}`) and `{nonce<n>}` filled in, as the
/// generators fill them in.
fn proof_path(secret: &Secret, host: &str, path: &str) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let end = start + rest[start..].find('}').unwrap();
        let inner = &rest[start + 1..end];
        let filled = if let Some((kind, n)) = inner.split_once(':') {
            let mac = challenge_signature(secret, host, &nonce(n));
            match kind {
                "SIG" => mac.to_uppercase(),
                "sigpct" => mac.bytes().fold(String::new(), |mut out, b| {
                    write!(out, "%{b:02X}").unwrap();
                    out
                }),
                _ => mac,
            }
        } else {
            nonce(inner)
        };
        out.push_str(&filled);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

fn optional(value: Option<String>) -> Value {
    value.map_or(Value::Null, Value::String)
}

fn answer(status: u16, body: &Value) -> Value {
    match read_answer(status, body) {
        Err(_) => json!({ "usable": false }),
        Ok(DecideAnswer::UnknownPayment { retry_after }) => {
            json!({ "action": "unknown_payment", "retry_after": retry_after })
        }
        Ok(DecideAnswer::Respond(r)) => {
            let headers: Map<String, Value> = r
                .headers
                .iter()
                .map(|(k, v)| (k.to_lowercase(), json!(v)))
                .filter(|(k, _)| k != "cache-control")
                .collect();
            let body = (![204, 205, 304].contains(&r.status)).then_some(r.body);
            json!({ "action": "respond", "status": r.status, "headers": headers, "body": body })
        }
        Ok(DecideAnswer::Pass(p)) => {
            let hold = p.settle_after.map(|s| s.max_bytes);
            let remember = if hold.is_some() {
                None
            } else {
                p.remember_seconds
            };
            json!({
                "action": "pass",
                "headers": p.response_headers,
                "settle_after": hold,
                "capture": p.capture.map(|c| json!({ "token": c.token, "max_bytes": c.max_bytes })),
                "remember": remember,
            })
        }
    }
}

fn enroll(document: &Value) -> Value {
    let Ok(read) = read_enroll_answer(document) else {
        return json!({ "readable": false, "ask_again": UNREADABLE_RETRY_SECONDS, "primary": null, "own": null, "sites": [] });
    };
    let site = |s: &stilebase_protocol::enroll::Site| json!({ "host": s.host, "gateway_id": s.gateway_id, "site_key": s.site_key });
    json!({
        "readable": true,
        "ask_again": read.ask_again_seconds,
        "primary": read.primary.as_ref().map(site),
        "own": read.own.as_ref().map(|s| json!({ "gateway_id": s.gateway_id, "site_key": s.site_key })),
        "sites": read.sites.iter().map(site).collect::<Vec<_>>(),
    })
}

fn headers_of(value: &Value) -> Vec<(String, String)> {
    if let Some(list) = value.as_array() {
        return list.iter().map(|p| (text(&p[0]), text(&p[1]))).collect();
    }
    let count = value["generate"].as_u64().unwrap();
    let every = value["strip_every"].as_u64().unwrap();
    (0..count)
        .map(|i| {
            let name = if i % every == 0 {
                "x-strip".to_owned()
            } else {
                format!("x-h{i}")
            };
            (name, format!("v{i}"))
        })
        .collect()
}

fn decide(case: &Value) -> Value {
    let r = &case["request"];
    let headers = headers_of(&r["headers"]);
    let edge = Edge {
        asn: r["asn"].as_u64(),
        http_protocol: r["http_protocol"].as_str().map(str::to_owned),
    };
    let ip = r["ip"].as_str();
    let request = VisitorRequest {
        method: r["method"].as_str().unwrap(),
        scheme: r["scheme"].as_str().unwrap(),
        path: r["path"].as_str().unwrap(),
        client_ip: ip,
        headers: &headers,
        edge: Some(&edge),
        host: None,
    };
    let settings = Settings::read(&case["settings"]).unwrap();
    serde_json::to_value(decide_body(
        &request,
        &settings,
        case["assume_https"].as_bool().unwrap(),
    ))
    .unwrap()
}

/// The crate's answers to every case of every section, in the generators' shapes.
fn rust_answers(cases: &Value) -> Map<String, Value> {
    let secret = cases["secret"].as_str().unwrap();
    let install = Secret::new(cases["install_secret"].as_str().unwrap());
    let list = |name: &str| cases[name].as_array().unwrap().clone();
    let mut out = Map::new();
    let signing = list("signing")
        .iter()
        .map(|c| {
            let key = c.get("secret").map_or_else(|| secret.to_owned(), text);
            let signed = sign(
                &Secret::new(key),
                c["method"].as_str().unwrap(),
                c["path"].as_str().unwrap(),
                text(&c["body"]).as_bytes(),
                c["timestamp"].as_u64().unwrap(),
            );
            json!({ "timestamp": signed.timestamp, "signature": signed.signature })
        })
        .collect();
    out.insert("signing".into(), Value::Array(signing));
    let keys = |name: &str, parse: &dyn Fn(&str) -> Option<(String, String)>| {
        Value::Array(
            list(name)
                .iter()
                .map(|k| {
                    parse(k.as_str().unwrap())
                        .map_or(Value::Null, |(id, s)| json!({ "id": id, "secret": s }))
                })
                .collect(),
        )
    };
    out.insert(
        "site_keys".into(),
        keys("site_keys", &|k| {
            parse_site_key(k)
                .ok()
                .map(|p| (p.gateway_id, p.secret.expose().to_owned()))
        }),
    );
    out.insert(
        "install_keys".into(),
        keys("install_keys", &|k| {
            parse_install_key(k)
                .ok()
                .map(|p| (p.key_id, p.secret.expose().to_owned()))
        }),
    );
    let strings =
        |name: &str, f: &dyn Fn(&Value) -> Value| Value::Array(list(name).iter().map(f).collect());
    out.insert(
        "client_ips".into(),
        strings("client_ips", &|v| optional(normalize_ip(v.as_str()))),
    );
    out.insert(
        "hosts".into(),
        strings("hosts", &|v| json!(normalize_host(v.as_str().unwrap()))),
    );
    out.insert(
        "domains".into(),
        strings("domains", &|v| optional(bare_domain(&text(v)))),
    );
    out.insert(
        "proofs".into(),
        strings("proofs", &|c| {
            let host = c["host"].as_str().unwrap();
            let path = proof_path(&install, host, c["path"].as_str().unwrap());
            optional(proof_answer(
                &install,
                host,
                c["method"].as_str().unwrap(),
                &path,
            ))
        }),
    );
    let settings =
        |d: &Value| Settings::read(d).map_or(Value::Null, |s| serde_json::to_value(s).unwrap());
    out.insert("settings".into(), strings("settings", &settings));
    out.insert(
        "settings_large_numbers".into(),
        strings("settings_large_numbers", &settings),
    );
    out.insert(
        "answers".into(),
        strings("answers", &|c| {
            answer(
                u16::try_from(c["status"].as_u64().unwrap()).unwrap(),
                &c["body"],
            )
        }),
    );
    out.insert("decide_bodies".into(), strings("decide_bodies", &decide));
    out.insert("enroll_answers".into(), strings("enroll_answers", &enroll));
    out
}

/// What a case says about `implementation`, from the case itself or from `known_by_index`.
fn known<'a>(
    cases: &'a Value,
    section: &str,
    index: usize,
    implementation: &str,
) -> Option<&'a str> {
    let case = &cases[section][index];
    case.get("known")
        .and_then(|k| k[implementation].as_str())
        .or_else(|| cases["known_by_index"][section][index.to_string()][implementation].as_str())
}

const SECTIONS: [&str; 11] = [
    "signing",
    "site_keys",
    "install_keys",
    "client_ips",
    "hosts",
    "domains",
    "proofs",
    "settings",
    "answers",
    "decide_bodies",
    "enroll_answers",
];

/// Every disagreement between the crate and an SDK, as text, over every case no SDK is excused on.
fn disagreements() -> Vec<String> {
    let r = recorded();
    let ours = rust_answers(&r.cases);
    let mut found = Vec::new();
    let mut compared = 0;
    for section in SECTIONS {
        let rust = ours[section].as_array().unwrap();
        for (implementation, theirs) in [("python", &r.python), ("js", &r.js)] {
            let theirs = theirs[section].as_array().unwrap();
            assert_eq!(
                rust.len(),
                theirs.len(),
                "{section}: regenerate {implementation}.json"
            );
            for (index, (a, b)) in rust.iter().zip(theirs).enumerate() {
                if known(&r.cases, section, index, implementation).is_some() {
                    continue;
                }
                compared += 1;
                if a != b {
                    found.push(format!(
                        "{section}[{index}] {}: rust {a} but {implementation} {b}",
                        r.cases[section][index]
                    ));
                }
            }
        }
    }
    assert_ne!(compared, 0, "nothing compared");
    found
}

#[test]
fn the_crate_answers_every_edge_case_as_both_sdks_do() {
    let found = disagreements();
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// The recorded answers are each SDK's own: the two agree everywhere no case says otherwise, so a stale or
/// hand-edited recording shows up here.
#[test]
fn the_sdks_agree_with_each_other_except_where_a_case_says() {
    let r = recorded();
    let mut found = Vec::new();
    for section in SECTIONS {
        let python = r.python[section].as_array().unwrap();
        let js = r.js[section].as_array().unwrap();
        for (index, (a, b)) in python.iter().zip(js).enumerate() {
            let excused = ["python", "js"]
                .iter()
                .any(|i| known(&r.cases, section, index, i).is_some());
            if a != b && !excused {
                found.push(format!("{section}[{index}]: python {a}, js {b}"));
            }
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}

/// Numbers past what a signed 64-bit integer holds: the SDKs keep them (Python exactly, JavaScript as a double);
/// the crate saturates at `i64::MAX`, which is as good as forever for every field a settings document has.
#[test]
fn settings_numbers_past_sixty_four_bits_saturate() {
    let r = recorded();
    let ours = rust_answers(&r.cases);
    let rust = ours["settings_large_numbers"].as_array().unwrap();
    let python = r.python["settings_large_numbers"].as_array().unwrap();
    let max = u64::try_from(i64::MAX).unwrap();
    for (a, b) in rust.iter().zip(python) {
        let theirs = b["refresh_seconds"].as_u64().unwrap_or(u64::MAX);
        assert_eq!(
            a["refresh_seconds"].as_u64().unwrap(),
            theirs.min(max),
            "{b}"
        );
    }
}

/// The SDKs send header bytes decoded as Latin-1 (`latin1`): the bytes of the case's non-ASCII header, decoded that
/// way, give the body both SDKs recorded for the same text.
#[test]
fn latin1_header_bytes_give_the_body_both_sdks_recorded() {
    let r = recorded();
    let index = r.cases["decide_bodies"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| c["label"] == "latin1")
        .unwrap();
    let headers = vec![
        (latin1(b"X-Name"), latin1(b"caf\xe9 \xff\x80 \xa0x")),
        (latin1(b"User-Agent"), latin1(&[0xe9])),
    ];
    let request = VisitorRequest {
        method: "get",
        scheme: "https",
        path: "/caf\u{e9}",
        client_ip: None,
        headers: &headers,
        edge: None,
        host: None,
    };
    let settings = Settings::read(&r.cases["decide_bodies"][index]["settings"]).unwrap();
    let ours = serde_json::to_value(decide_body(&request, &settings, true)).unwrap();
    assert_eq!(ours["headers"][0][1], "caf\u{e9} \u{ff}\u{80} \u{a0}x");
    for sdk in [&r.python, &r.js] {
        assert_eq!(ours, sdk["decide_bodies"][index]);
    }
}
