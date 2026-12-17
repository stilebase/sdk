//! Synthetic `decide` and `settle` bodies (`tests/server_reading/cases.json`) and how Stilebase's server read each one
//! (`server.json`, recorded from the server): refused or not, every field it kept, the
//! visitor's address after its normalization, the payment it found and, for `settle`, the delivery.
//!
//! The crate must read each body as the server does. Where it does not, the case says so (`differs`: the fields,
//! `because`: a key into the file's `because`, which says the direction and whether it is a defect); the test fails on
//! any difference not listed and on any listed one that has gone, so the tags are always the truth.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::{json, Value};
use stilebase_protocol::address::normalize_ip;
use stilebase_protocol::decide::{payment, DecideBody, SettleBody};

struct Recorded {
    cases: Value,
    server: Value,
}

fn recorded() -> Recorded {
    let read = |text: &str| serde_json::from_str::<Value>(text).unwrap();
    Recorded {
        cases: read(include_str!("server_reading/cases.json")),
        server: read(include_str!("server_reading/server.json")),
    }
}

/// The crate's reading in the shape the server's was recorded in.
fn crate_reading(decide: Result<DecideBody, ()>, delivery: Option<Value>) -> Value {
    let Ok(body) = decide else {
        return json!({ "refused": true });
    };
    let edge = body.edge.clone().unwrap_or_default();
    let mut out = json!({
        "refused": false,
        "method": body.request.method,
        "scheme": body.request.scheme,
        "path": body.request.path,
        "host": body.request.host,
        "client_ip": body.client_ip,
        "client_ip_normalized": normalize_ip(body.client_ip.as_deref()),
        "headers": body.headers,
        "cookies": body.cookies,
        "asn": edge.asn,
        "http_protocol": edge.http_protocol,
        "payment": payment(&body),
    });
    if let Some(delivery) = delivery {
        out["delivery"] = delivery;
    }
    out
}

fn read_decide(document: &Value) -> Value {
    crate_reading(DecideBody::read(document).map_err(|_| ()), None)
}

fn read_settle(document: &Value) -> Value {
    match SettleBody::read(document) {
        Err(_) => json!({ "refused": true }),
        Ok(settle) => crate_reading(
            Ok(settle.decide),
            Some(json!({
                "status": settle.delivery.status,
                "size": settle.delivery.size,
                "sha256": settle.delivery.sha256,
            })),
        ),
    }
}

/// The fields two readings differ in (only `refused` when one of them refused the body).
fn differing(server: &Value, ours: &Value) -> Vec<String> {
    if server["refused"] != ours["refused"] {
        return vec!["refused".to_owned()];
    }
    if ours["refused"] == true {
        return Vec::new();
    }
    let fields = [
        "method",
        "scheme",
        "path",
        "host",
        "client_ip",
        "client_ip_normalized",
        "headers",
        "cookies",
        "asn",
        "http_protocol",
        "payment",
        "delivery",
    ];
    fields
        .iter()
        .filter(|f| server.get(**f) != ours.get(**f))
        .map(|f| (*f).to_owned())
        .collect()
}

#[test]
fn the_crate_reads_every_body_as_the_server_does_but_where_a_case_says() {
    let r = recorded();
    let mut found = Vec::new();
    let mut compared = 0;
    for (section, read) in [
        ("decide", read_decide as fn(&Value) -> Value),
        ("settle", read_settle),
    ] {
        let cases = r.cases[section].as_array().unwrap();
        let server = r.server[section].as_array().unwrap();
        assert_eq!(
            cases.len(),
            server.len(),
            "{section}: re-record server.json"
        );
        for (case, theirs) in cases.iter().zip(server) {
            compared += 1;
            let why = case["why"].as_str().unwrap();
            let fields = differing(theirs, &read(&case["body"]));
            let listed: Vec<String> = case["differs"].as_array().map_or_else(Vec::new, |l| {
                l.iter().map(|f| f.as_str().unwrap().to_owned()).collect()
            });
            if let Some(reason) = case.get("because") {
                assert!(
                    r.cases["because"][reason.as_str().unwrap()].is_string(),
                    "{section} {why:?}: no such reason {reason}"
                );
            }
            if fields != listed {
                found.push(format!(
                    "{section} {why:?}: listed as differing in {listed:?}, differs in {fields:?}"
                ));
            }
        }
    }
    assert!(compared > 200, "compared {compared}");
    assert!(found.is_empty(), "{}", found.join("\n"));
}
