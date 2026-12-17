//! How a server reads what gates send: `decide` leniently (a refused call lets the visitor through unpaid), `settle`'s
//! delivery strictly (money depends on it), the payment header, and the keys a visitor's headers may be signed with.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

use serde_json::{json, Value};
use stilebase_protocol::decide::{payment, DecideBody, Delivery, SettleBody};
use stilebase_protocol::error::DocumentError;
use stilebase_protocol::keys::Secret;
use stilebase_protocol::marks::{collect_header, probe_header};
use stilebase_protocol::rotation::KeyVersions;
use stilebase_protocol::signing::{sign, SignedCall};

const NOW: u64 = 1_792_756_800;
const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn read(document: &Value) -> DecideBody {
    DecideBody::read(document).unwrap()
}

fn with_request(extra: &Value) -> Value {
    let mut document = json!({"request": {"path": "/p"}});
    for (key, value) in extra.as_object().unwrap() {
        document[key] = value.clone();
    }
    document
}

#[test]
fn a_null_is_a_field_left_out_and_defaults_fill_in() {
    let body = read(&json!({
        "request": {"method": null, "scheme": null, "path": "/p", "host": null},
        "client_ip": null, "headers": null, "cookies": null, "credentials": null, "edge": null
    }));
    assert_eq!(body.request.method, "GET");
    assert_eq!(body.request.scheme, "https");
    assert_eq!(body.request.host, None);
    assert!(body.headers.is_empty() && body.cookies.is_empty() && body.edge.is_none());
    assert!(!body.credentials);
    let minimal = read(&json!({"request": {"path": "/p"}}));
    assert_eq!(
        (
            minimal.request.method.as_str(),
            minimal.request.scheme.as_str()
        ),
        ("GET", "https")
    );
}

#[test]
fn values_of_the_wrong_kind_are_treated_as_absent_never_refused() {
    let body = read(&json!({
        "request": {"method": 5, "scheme": ["x"], "path": "/p", "host": 3},
        "client_ip": 1234, "headers": "no", "cookies": [1], "credentials": "yes",
        "edge": {"asn": "abc", "http_protocol": 2}
    }));
    assert_eq!(
        (body.request.method.as_str(), body.request.scheme.as_str()),
        ("GET", "https")
    );
    assert_eq!(body.client_ip, None);
    assert!(body.headers.is_empty() && body.cookies.is_empty() && !body.credentials);
    let edge = body.edge.unwrap();
    assert_eq!((edge.asn, edge.http_protocol), (None, None));
    // An asn the way JSON may write an integer.
    let edge = read(&with_request(&json!({"edge": {"asn": 16509.0}})))
        .edge
        .unwrap();
    assert_eq!(edge.asn, Some(16509));
    let edge = read(&with_request(&json!({"edge": {"asn": -1}})))
        .edge
        .unwrap();
    assert_eq!(edge.asn, None);
}

#[test]
fn malformed_header_entries_are_skipped_and_the_rest_kept() {
    let body = read(&with_request(&json!({"headers": [
        ["a", "1"], ["b"], ["c", "2", "3"], [1, "x"], ["d", 5], "e", null, ["f", "6"]
    ]})));
    assert_eq!(
        body.headers,
        vec![
            ("a".to_owned(), "1".to_owned()),
            ("f".to_owned(), "6".to_owned())
        ]
    );
}

#[test]
fn long_values_and_lists_are_cut_at_the_limits_never_refused() {
    let headers: Vec<Value> = (0..150).map(|i| json!([format!("h{i}"), "v"])).collect();
    let body = read(&json!({
        "request": {
            "method": "M".repeat(30), "scheme": "s".repeat(30), "path": format!("/{}", "p".repeat(5000)),
            "host": "h".repeat(400)
        },
        "client_ip": "1".repeat(46),
        "headers": headers,
        "cookies": {"a": "x", "b": "x", "c": "x", "d": "x", "e": "x", "f": "x", "g": "x"},
        "edge": {"http_protocol": "H".repeat(40)}
    }));
    assert_eq!(body.request.method.len(), 10);
    assert_eq!(body.request.scheme.len(), 10);
    assert_eq!(body.request.path.chars().count(), 4096);
    assert_eq!(body.request.host.unwrap().len(), 300);
    assert_eq!(body.client_ip, None, "longer than any address, so none");
    assert_eq!(body.headers.len(), 100);
    assert_eq!(body.cookies.len(), 5);
    assert_eq!(body.edge.unwrap().http_protocol.unwrap().len(), 20);

    let long = read(&with_request(&json!({
        "headers": [["n".repeat(150), "v".repeat(20_000)]],
        "cookies": {"c".repeat(150): "v".repeat(900)},
        "client_ip": "2001:0db8:0000:0000:0000:0000:0000:0001",
    })));
    assert_eq!(long.headers[0].0.len(), 100);
    assert_eq!(long.headers[0].1.len(), 16_384);
    let (name, value) = long.cookies.iter().next().unwrap();
    assert_eq!((name.len(), value.len()), (100, 512));
    assert_eq!(
        long.client_ip.unwrap(),
        "2001:db8::1",
        "a valid address is kept in canonical text"
    );
}

#[test]
fn text_is_cut_by_characters_not_bytes() {
    let body = read(&with_request(
        &json!({"headers": [["n", "\u{e9}".repeat(20_000)]]}),
    ));
    assert_eq!(body.headers[0].1.chars().count(), 16_384);
}

#[test]
fn a_body_with_no_request_line_or_path_is_the_one_thing_refused() {
    assert_eq!(
        DecideBody::read(&json!([])).err(),
        Some(DocumentError::NotAnObject)
    );
    assert!(DecideBody::read(&json!({})).is_err());
    assert!(DecideBody::read(&json!({"request": null})).is_err());
    assert!(DecideBody::read(&json!({"request": {}})).is_err());
    assert!(DecideBody::read(&json!({"request": {"path": 5}})).is_err());
}

fn delivery(status: impl Into<Value>, size: impl Into<Value>, sha: impl Into<Value>) -> Value {
    let (status, size, sha): (Value, Value, Value) = (status.into(), size.into(), sha.into());
    json!({"request": {"path": "/p"}, "delivery": {"status": status, "size": size, "sha256": sha}})
}

#[test]
fn a_delivery_is_checked_as_strictly_as_money_requires() {
    let sha = "a".repeat(64);
    let ok = SettleBody::read(&delivery(json!(200), json!(10_485_760), json!(sha))).unwrap();
    assert_eq!(ok.delivery.size, 10_485_760);
    for status in [
        json!(99),
        json!(600),
        json!(200.5),
        json!("200"),
        json!(null),
        json!(true),
    ] {
        assert_eq!(
            SettleBody::read(&delivery(status.clone(), json!(1), json!(sha))).err(),
            Some(DocumentError::BadField("delivery.status")),
            "{status}"
        );
    }
    for size in [
        json!(-1),
        json!(10_485_761),
        json!(1.5),
        json!("1"),
        json!(null),
    ] {
        assert_eq!(
            SettleBody::read(&delivery(json!(200), size.clone(), json!(sha))).err(),
            Some(DocumentError::BadField("delivery.size")),
            "{size}"
        );
    }
    for hash in [
        json!("a".repeat(63)),
        json!("a".repeat(65)),
        json!("A".repeat(64)),
        json!(format!("{}g", "a".repeat(63))),
        json!(format!("{}\n", "a".repeat(63))),
        json!(null),
        json!(5),
    ] {
        assert_eq!(
            SettleBody::read(&delivery(json!(200), json!(1), hash.clone())).err(),
            Some(DocumentError::BadField("delivery.sha256")),
            "{hash}"
        );
    }
    for status in [100, 599] {
        assert!(SettleBody::read(&delivery(json!(status), json!(0), json!(sha))).is_ok());
    }
    assert_eq!(
        SettleBody::read(&json!({"request": {"path": "/p"}})).err(),
        Some(DocumentError::BadField("delivery"))
    );
    assert_eq!(
        SettleBody::read(
            &delivery(json!(200), json!(1), json!(sha))
                .as_object()
                .map(|_| json!({"request": {"path": "/p"}, "delivery": []}))
                .unwrap()
        )
        .err(),
        Some(DocumentError::NotAnObject)
    );
    assert_eq!(
        Delivery::read(&json!({"status": 200, "size": 0, "sha256": sha}))
            .unwrap()
            .status,
        200
    );
}

#[test]
fn the_settle_body_reads_its_request_strictly_because_a_refused_settle_charges_nothing() {
    let sha = "b".repeat(64);
    let with = |request: Value, extra: Value| {
        let mut document = delivery(200, 1, sha.as_str());
        document["request"] = request;
        for (key, value) in extra.as_object().unwrap() {
            document[key] = value.clone();
        }
        SettleBody::read(&document)
    };
    assert!(with(json!({"path": "/p"}), json!({})).is_ok());
    for (request, extra, field) in [
        (json!({"path": "/p", "method": 5}), json!({}), "method"),
        (json!({"path": "/p", "method": null}), json!({}), "method"),
        (json!({"path": "/p", "scheme": []}), json!({}), "scheme"),
        (json!({"path": "/p", "host": 1}), json!({}), "host"),
        (json!({"path": "/p"}), json!({"client_ip": 5}), "client_ip"),
        (json!({"path": "/p"}), json!({"headers": "x"}), "headers"),
        (
            json!({"path": "/p"}),
            json!({"headers": [["a"]]}),
            "headers",
        ),
        (
            json!({"path": "/p"}),
            json!({"headers": [["a", 1]]}),
            "headers",
        ),
        (json!({"path": "/p"}), json!({"cookies": [1]}), "cookies"),
        (
            json!({"path": "/p"}),
            json!({"cookies": {"a": 1}}),
            "cookies",
        ),
        (
            json!({"path": "/p"}),
            json!({"credentials": "yes"}),
            "credentials",
        ),
        (json!({"path": "/p"}), json!({"edge": 3}), "edge"),
        (
            json!({"path": "/p"}),
            json!({"edge": {"asn": "x"}}),
            "edge.asn",
        ),
        (
            json!({"path": "/p"}),
            json!({"edge": {"http_protocol": 2}}),
            "http_protocol",
        ),
    ] {
        assert_eq!(
            with(request, extra.clone()).err(),
            Some(DocumentError::BadField(field)),
            "{extra}"
        );
    }
    // A null where a field may be left out is left out, and limits cut rather than refuse.
    let ok = with(
        json!({"path": "/p", "host": null}),
        json!({"client_ip": null, "headers": null, "cookies": null, "credentials": null, "edge": null}),
    )
    .unwrap();
    assert_eq!(ok.decide.request.method, "GET");
    let cut = with(json!({"path": "/p", "method": "M".repeat(30)}), json!({})).unwrap();
    assert_eq!(cut.decide.request.method.len(), 10);
    // The decide reader stays lenient on the same input.
    assert!(DecideBody::read(&json!({"request": {"path": "/p", "method": 5}})).is_ok());
}

#[test]
fn the_visitor_address_is_kept_only_as_an_address_in_canonical_text() {
    let ip = |value: Value| read(&with_request(&json!({"client_ip": value}))).client_ip;
    for (given, kept) in [
        ("203.0.113.7", Some("203.0.113.7")),
        ("  203.0.113.7\n", Some("203.0.113.7")),
        ("::ffff:8.8.8.8", Some("8.8.8.8")),
        ("::FFFF:8.8.8.8", Some("8.8.8.8")),
        ("2001:DB8:0:0:0:0:0:1", Some("2001:db8::1")),
        ("2600:1f28:365:80bf::1", Some("2600:1f28:365:80bf::1")),
        ("unknown", None),
        ("", None),
        ("203.0.113.07", None),
        ("203.0.113", None),
        ("203.0.113.256", None),
        ("1.2.3.4:80", None),
        ("1.2.3.4, 5.6.7.8", None),
        ("fe80::1%eth0", None),
    ] {
        assert_eq!(ip(json!(given)).as_deref(), kept, "{given:?}");
    }
    assert_eq!(ip(json!(5)), None);
}

fn headers_body(headers: &[(&str, &str)]) -> DecideBody {
    let list: Vec<Value> = headers.iter().map(|(n, v)| json!([n, v])).collect();
    read(&with_request(&json!({ "headers": list })))
}

#[test]
fn the_payment_is_the_signature_header_else_the_v1_one_in_any_case() {
    assert_eq!(
        payment(&headers_body(&[("Payment-Signature", "sig")])).as_deref(),
        Some("sig")
    );
    assert_eq!(
        payment(&headers_body(&[("X-PAYMENT", "old")])).as_deref(),
        Some("old")
    );
    assert_eq!(
        payment(&headers_body(&[
            ("x-payment", "old"),
            ("PAYMENT-SIGNATURE", "new")
        ]))
        .as_deref(),
        Some("new")
    );
    assert_eq!(payment(&headers_body(&[("user-agent", "x")])), None);
    assert_eq!(payment(&headers_body(&[])), None);
    assert_eq!(
        headers_body(&[("x-payment", "old")]).payment().as_deref(),
        Some("old")
    );
}

#[test]
fn repeated_lines_join_and_an_empty_first_line_still_carries_a_payment() {
    let lines = headers_body(&[("payment-signature", "a"), ("Payment-Signature", "b")]);
    assert_eq!(payment(&lines).as_deref(), Some("a, b"));
    let empty_first = headers_body(&[("payment-signature", ""), ("payment-signature", "real")]);
    assert_eq!(payment(&empty_first).as_deref(), Some(", real"));
}

#[test]
fn an_empty_header_is_none_and_a_blank_one_is_reported_unless_a_real_one_exists() {
    assert_eq!(payment(&headers_body(&[("payment-signature", "")])), None);
    assert_eq!(
        payment(&headers_body(&[("payment-signature", "  ")])).as_deref(),
        Some("  ")
    );
    assert_eq!(
        payment(&headers_body(&[
            ("payment-signature", "  "),
            ("x-payment", "real")
        ]))
        .as_deref(),
        Some("real")
    );
    assert_eq!(
        payment(&headers_body(&[
            ("payment-signature", ""),
            ("x-payment", "real")
        ]))
        .as_deref(),
        Some("real")
    );
}

#[test]
fn the_separators_u001c_to_u001f_are_blank_like_any_whitespace() {
    for blank in [
        "\u{1c}",
        "\u{1d}",
        "\u{1e}",
        "\u{1f}",
        " \u{1f}\t",
        "\u{a0}",
        "\u{2003}",
    ] {
        assert_eq!(
            payment(&headers_body(&[
                ("payment-signature", blank),
                ("x-payment", "real")
            ]))
            .as_deref(),
            Some("real"),
            "{blank:?}"
        );
        // Alone it is still reported: when in doubt a payment is reported.
        assert_eq!(
            payment(&headers_body(&[("payment-signature", blank)])).as_deref(),
            Some(blank)
        );
    }
}

fn secret_for(version: u32) -> Secret {
    Secret::new(format!("sbsec_v{version}"))
}

#[test]
fn a_collect_or_probe_header_made_with_a_leaked_key_is_refused_while_its_call_is_accepted() {
    let now = i64::try_from(NOW).unwrap();
    let versions = KeyVersions {
        current: 3,
        pending: None,
        previous: Some(2),
        previous_until: Some(now + 1000),
        previous_leaked: true,
    };
    let leaked = secret_for(2);
    let collect = collect_header(&leaked, "GET", "/p", NOW, NONCE);
    let probe = probe_header(&leaked, NOW, NONCE);
    assert_eq!(
        versions.collector_nonce(now, secret_for, &collect, "GET", "/p"),
        None
    );
    assert_eq!(versions.probe_nonce(now, secret_for, &probe), None);

    // The same key still verifies a call the gate itself signs.
    let signed = sign(&leaked, "POST", "/p", b"", NOW);
    let call = SignedCall {
        timestamp: &signed.timestamp,
        signature: &signed.signature,
        method: "POST",
        path: "/p",
        body: b"",
    };
    assert_eq!(versions.verifying_version(now, secret_for, &call), Ok(2));
}

#[test]
fn collect_and_probe_headers_made_with_a_trusted_key_are_accepted() {
    let now = i64::try_from(NOW).unwrap();
    let rotated = KeyVersions {
        current: 3,
        pending: Some(4),
        previous: Some(2),
        previous_until: Some(now + 1000),
        previous_leaked: false,
    };
    for version in [2, 3, 4] {
        let key = secret_for(version);
        let collect = collect_header(&key, "GET", "/p", NOW, NONCE);
        let probe = probe_header(&key, NOW, NONCE);
        assert_eq!(
            rotated
                .collector_nonce(now, secret_for, &collect, "GET", "/p")
                .as_deref(),
            Some(NONCE)
        );
        assert_eq!(
            rotated.probe_nonce(now, secret_for, &probe).as_deref(),
            Some(NONCE)
        );
    }
    let unknown = collect_header(&secret_for(9), "GET", "/p", NOW, NONCE);
    assert_eq!(
        rotated.collector_nonce(now, secret_for, &unknown, "GET", "/p"),
        None
    );
    // The previous key's window ends at now + 1000: a fresh value made with it is trusted one second before, and not
    // at the end (the value's own age is the same in both, so only the key's window decides).
    let before = collect_header(&secret_for(2), "GET", "/p", NOW + 999, NONCE);
    assert_eq!(
        rotated
            .collector_nonce(now + 999, secret_for, &before, "GET", "/p")
            .as_deref(),
        Some(NONCE)
    );
    let after = collect_header(&secret_for(2), "GET", "/p", NOW + 1000, NONCE);
    assert_eq!(
        rotated.collector_nonce(now + 1000, secret_for, &after, "GET", "/p"),
        None
    );
}

#[test]
fn debug_shows_the_path_without_its_query() {
    let body = read(&json!({"request": {"path": "/p?token=QUERYTOKEN&x=1"}}));
    let shown = format!("{body:?}");
    assert!(
        shown.contains("\"/p\"") && !shown.contains("QUERYTOKEN"),
        "{shown}"
    );
    let settle = SettleBody::read(&json!({
        "request": {"path": "/p?token=QUERYTOKEN"},
        "delivery": {"status": 200, "size": 0, "sha256": "c".repeat(64)}
    }))
    .unwrap();
    assert!(!format!("{settle:?}").contains("QUERYTOKEN"));
    let headers = vec![("a".to_owned(), "b".to_owned())];
    let request = stilebase_protocol::decide::VisitorRequest {
        method: "GET",
        scheme: "https",
        path: "/p?token=QUERYTOKEN",
        client_ip: None,
        headers: &headers,
        edge: None,
        host: None,
    };
    assert!(!format!("{request:?}").contains("QUERYTOKEN"));
}
