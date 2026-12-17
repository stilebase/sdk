//! The crate's own regression cases for its readers: synthetic `decide` and `settle` bodies
//! (`tests/reader_cases/cases.json`) and what the crate reads from each (`expected.json`, in the same order): refused
//! or not, every field kept, the payment found and, for `settle`, the delivery. The expected readings follow the
//! rules in the documents of `DecideBody::read`, `SettleBody::read`, `Delivery::read` and `decide::payment`; when a
//! rule changes on purpose, regenerate `expected.json` and read its diff.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::{json, Value};
use stilebase_protocol::decide::{payment, DecideBody, SettleBody};

fn reading(decide: Option<DecideBody>, delivery: Option<Value>) -> Value {
    let Some(body) = decide else {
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
    reading(DecideBody::read(document).ok(), None)
}

fn read_settle(document: &Value) -> Value {
    match SettleBody::read(document) {
        Err(_) => json!({ "refused": true }),
        Ok(settle) => reading(
            Some(settle.decide),
            Some(json!({
                "status": settle.delivery.status,
                "size": settle.delivery.size,
                "sha256": settle.delivery.sha256,
            })),
        ),
    }
}

/// `WRITE_EXPECTED=1 cargo test --test reader_cases` writes `expected.json` from what the crate reads now; read its diff.
fn write_expected(cases: &Value) {
    let mut out = serde_json::Map::new();
    for (section, read) in [
        ("decide", read_decide as fn(&Value) -> Value),
        ("settle", read_settle),
    ] {
        let list: Vec<Value> = cases[section]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| read(&c["body"]))
            .collect();
        out.insert(section.to_owned(), Value::Array(list));
    }
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/reader_cases/expected.json");
    let mut text = serde_json::to_string_pretty(&out).unwrap();
    text.push('\n');
    std::fs::write(path, text).unwrap();
}

#[test]
fn the_crate_reads_every_body_as_recorded() {
    let cases: Value = serde_json::from_str(include_str!("reader_cases/cases.json")).unwrap();
    if std::env::var_os("WRITE_EXPECTED").is_some() {
        write_expected(&cases);
        return;
    }
    let expected: Value = serde_json::from_str(include_str!("reader_cases/expected.json")).unwrap();
    let mut compared = 0;
    let mut found = Vec::new();
    for (section, read) in [
        ("decide", read_decide as fn(&Value) -> Value),
        ("settle", read_settle),
    ] {
        let bodies = cases[section].as_array().unwrap();
        let wanted = expected[section].as_array().unwrap();
        assert_eq!(
            bodies.len(),
            wanted.len(),
            "{section}: regenerate expected.json"
        );
        for (case, want) in bodies.iter().zip(wanted) {
            compared += 1;
            let got = read(&case["body"]);
            if got != *want {
                found.push(format!(
                    "{section} {}: wanted {want}, read {got}",
                    case["why"]
                ));
            }
        }
    }
    assert_eq!(compared, 224);
    assert!(found.is_empty(), "{}", found.join("\n"));
}
