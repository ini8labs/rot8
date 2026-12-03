//! Tests for `model` (a child module of it, so private items are reachable via `super::`).
//! Reports travel as JSON from the agent to the dashboard and into the CBOM, so their shape is a contract.
use super::*;
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const ALL: [Prio; 5] = [Prio::Now, Prio::Next, Prio::Later, Prio::Vendor, Prio::Safe];

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().expect("a JSON object").keys().cloned().collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn round_trip(r: &Report) -> Report {
    serde_json::from_str(&serde_json::to_string(r).unwrap()).expect("a report reads back")
}

fn sample_report() -> Report {
    let mut ep = Endpoint::new("api.example.com", 443, "TLS 1.3");
    ep.kx = "X25519".into();
    ep.suite = "TLS13_AES_128_GCM_SHA256".into();
    ep.ms = 42;
    ep.ip = "192.0.2.10".into();
    ep.provider = Some("Example Cloud".into());
    ep.found_by = vec!["crt.sh".into(), "dns".into()];
    ep.cert = Some(CertInfo {
        subject: "CN=api.example.com".into(), issuer: "CN=Example Test CA".into(), key: "RSA 2048".into(), sig: "sha256WithRSAEncryption".into(),
        not_after: "2027-03-01".into(), not_after_year: 2027, is_ca: false, sha256: "ab".repeat(32), quantum_safe: false,
        sans: vec!["api.example.com".into(), "www.example.com".into()],
    });
    let mut dbep = Endpoint::new("db.example.internal", 5432, "PostgreSQL without TLS");
    dbep.db = "PostgreSQL".into();
    dbep.plaintext = true;
    let mut down = Endpoint::new("down.example.com", 443, "");
    down.error = Some("Connection refused".into());
    let lock = Lock {
        id: "ep:api.example.com:443".into(), rank: 1, title: "api.example.com".into(), what: "TLS 1.3 key exchange · port 443".into(), algorithm: "X25519".into(),
        places: vec![Place { kind: "Outside".into(), path: "api.example.com:443".into(), how: "TLS check (rustls)".into() },
                     Place { kind: "Config".into(), path: "repo/deploy/api.conf:12".into(), how: "nginx config".into() }],
        internet_facing: true, data_years: 2.5, assumed: false, priority: Prio::Now, fix: "Quick win".into(), action: "Turn on hybrid key exchange (X25519MLKEM768)".into(),
        hits: vec![Hit { rule: "R1".into(), title: "Internet-facing key exchange without post-quantum protection".into(), detail: "X25519 only".into(), effect: "Sets: Next".into() }],
        extra: Some("Certificate RSA 2048 · CN=Example Test CA · valid to 2027-03-01".into()),
    };
    let safe = Lock { id: "ep:pq.example.com:443".into(), rank: 0, priority: Prio::Safe, fix: "—".into(), extra: None, ..lock.clone() };
    Report {
        target: "example.com".into(), when: "4 December 2026, 10:00 UTC".into(), mode: "scan".into(), endpoints: vec![ep, dbep, down], locks: vec![lock, safe],
        findings: 3, score: 65, counts: Counts { now: 1, next: 0, later: 0, vendor: 0, safe: 1 },
        engines: vec![EngineRun { name: "rot8 discovery + TLS probe (rustls + aws-lc-rs)".into(), what: "Outside".into(), status: "ok".into(), items: 3, secs: 1.25,
            note: "a note".into(), target: "example.com".into(), left_out: 2, detail: "0 of 2 reachable endpoints offer hybrid post-quantum key exchange".into() }],
        notes: vec!["Planning year 2030".into()],
    }
}

/// The oldest shape the dashboard still has to read: no optional or later-added fields at all.
fn older_report() -> Value {
    json!({
        "target": "example.com", "when": "1 June 2026, 09:00 UTC", "mode": "check",
        "endpoints": [{"host": "api.example.com", "port": 443, "protocol": "TLS 1.3", "kx": "X25519", "pq": false, "suite": "TLS13_AES_128_GCM_SHA256",
                       "ms": 12, "ip": "192.0.2.10", "managed": false, "found_by": []}],
        "locks": [{"id": "ep:api.example.com:443", "rank": 1, "title": "api.example.com", "what": "TLS 1.3 key exchange · port 443", "algorithm": "X25519",
                   "places": [{"kind": "Outside", "path": "api.example.com:443", "how": "TLS check (rustls)"}], "internet_facing": true,
                   "data_years": 10, "assumed": true, "priority": "Now", "fix": "Config change", "action": "Turn on hybrid key exchange (X25519MLKEM768)",
                   "hits": [{"rule": "R1", "title": "t", "detail": "d", "effect": "Sets: Next"}]}],
        "findings": 1, "score": 30, "counts": {"now": 1, "next": 0, "later": 0, "vendor": 0, "safe": 0},
        "engines": [{"name": "rot8 discovery + TLS probe", "what": "Outside", "status": "ok", "items": 1, "secs": 0.5}],
        "notes": []
    })
}

// ---------------------------------------------------------------- priorities

#[test]
fn priorities_sort_from_rotate_now_to_safe() {
    let mut v = vec![Prio::Safe, Prio::Vendor, Prio::Now, Prio::Later, Prio::Next];
    v.sort();
    assert_eq!(v, ALL);
    assert!(ALL.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn priority_labels_are_the_words_the_report_shows() {
    let labels: Vec<&str> = ALL.iter().map(|p| p.label()).collect();
    assert_eq!(labels, ["Rotate now", "Next", "Later", "Vendor", "Safe"]);
}

#[test]
fn raising_a_priority_moves_one_level_toward_rotate_now() {
    assert_eq!(Prio::Later.up(), Prio::Next);
    assert_eq!(Prio::Next.up(), Prio::Now);
    assert_eq!(Prio::Now.up(), Prio::Now, "nothing is above Rotate now");
    assert_eq!(Prio::Vendor.up(), Prio::Vendor, "a vendor's lock is not yours to raise");
    assert_eq!(Prio::Safe.up(), Prio::Safe, "a safe lock stays safe");
}

#[test]
fn raising_never_lowers_a_priority_and_settles_after_two_steps() {
    for p in ALL {
        assert!(p.up() <= p, "{p:?}");
        assert_eq!(p.up().up().up(), p.up().up(), "{p:?}");
    }
}

#[test]
fn priorities_travel_as_their_variant_names() {
    for (p, name) in ALL.iter().zip(["Now", "Next", "Later", "Vendor", "Safe"]) {
        assert_eq!(serde_json::to_value(p).unwrap(), json!(name));
        assert_eq!(serde_json::from_value::<Prio>(json!(name)).unwrap(), *p);
    }
}

#[test]
fn unknown_or_relabelled_priorities_are_rejected() {
    for bad in [json!("Urgent"), json!("now"), json!("Rotate now"), json!(0), json!(null)] {
        assert!(serde_json::from_value::<Prio>(bad.clone()).is_err(), "{bad}");
    }
}

// ---------------------------------------------------------------- endpoints and defaults

#[test]
fn a_new_endpoint_starts_empty() {
    let e = Endpoint::new("api.example.com", 8443, "TLS 1.2");
    assert_eq!((e.host.as_str(), e.port, e.protocol.as_str()), ("api.example.com", 8443, "TLS 1.2"));
    assert!(e.kx.is_empty() && e.suite.is_empty() && e.ip.is_empty() && e.db.is_empty() && e.found_by.is_empty());
    assert!(!e.pq && !e.managed && !e.plaintext);
    assert!(e.cert.is_none() && e.error.is_none() && e.provider.is_none());
    assert_eq!(e.ms, 0);
}

#[test]
fn defaults_are_zero_and_empty() {
    let c = Counts::default();
    assert_eq!((c.now, c.next, c.later, c.vendor, c.safe), (0, 0, 0, 0, 0));
    let r = EngineRun::default();
    assert!(r.name.is_empty() && r.status.is_empty() && r.note.is_empty() && r.target.is_empty() && r.detail.is_empty());
    assert_eq!((r.items, r.left_out, r.secs), (0, 0, 0.0));
    let ci = CertInfo::default();
    assert_eq!((ci.not_after_year, ci.is_ca, ci.quantum_safe), (0, false, false));
}

// ---------------------------------------------------------------- JSON shape

#[test]
fn a_report_round_trips_through_json() {
    let r = sample_report();
    let back = round_trip(&r);
    assert_eq!(serde_json::to_value(&back).unwrap(), serde_json::to_value(&r).unwrap());
    assert_eq!(back.locks[0].data_years, 2.5);
    assert_eq!(back.locks[0].priority, Prio::Now);
    assert_eq!(back.endpoints[0].cert.as_ref().unwrap().sans, ["api.example.com", "www.example.com"]);
    assert!(back.endpoints[1].plaintext);
    assert_eq!(back.endpoints[2].error.as_deref(), Some("Connection refused"));
}

#[test]
fn report_field_names_stay_stable() {
    let v = serde_json::to_value(sample_report()).unwrap();
    assert_eq!(keys(&v), set(&["target", "when", "mode", "endpoints", "locks", "findings", "score", "counts", "engines", "notes"]));
    assert_eq!(keys(&v["locks"][0]), set(&["id", "rank", "title", "what", "algorithm", "places", "internet_facing", "data_years", "assumed",
        "priority", "fix", "action", "hits", "extra"]));
    assert_eq!(keys(&v["locks"][0]["places"][0]), set(&["kind", "path", "how"]));
    assert_eq!(keys(&v["locks"][0]["hits"][0]), set(&["rule", "title", "detail", "effect"]));
    assert_eq!(keys(&v["endpoints"][0]), set(&["host", "port", "protocol", "kx", "pq", "suite", "cert", "error", "ms", "ip", "provider", "managed",
        "found_by", "db", "plaintext"]));
    assert_eq!(keys(&v["endpoints"][0]["cert"]), set(&["subject", "issuer", "key", "sig", "not_after", "not_after_year", "is_ca", "sha256",
        "quantum_safe", "sans"]));
    assert_eq!(keys(&v["counts"]), set(&["now", "next", "later", "vendor", "safe"]));
    assert_eq!(keys(&v["engines"][0]), set(&["name", "what", "status", "items", "secs", "note", "target", "left_out", "detail"]));
}

#[test]
fn values_use_the_json_types_the_dashboard_reads() {
    let v = serde_json::to_value(sample_report()).unwrap();
    assert_eq!(v["locks"][0]["priority"], json!("Now"));
    assert_eq!(v["locks"][0]["rank"], json!(1));
    assert_eq!(v["locks"][0]["data_years"], json!(2.5));
    assert_eq!(v["counts"]["now"], json!(1));
    assert_eq!(v["score"], json!(65));
    assert_eq!(v["endpoints"][0]["port"], json!(443));
    assert_eq!(v["endpoints"][0]["cert"]["not_after_year"], json!(2027));
    assert_eq!(v["engines"][0]["left_out"], json!(2));
}

#[test]
fn missing_optional_values_are_written_as_null() {
    let v = serde_json::to_value(sample_report()).unwrap();
    assert_eq!(v["locks"][1]["extra"], Value::Null);
    assert_eq!(v["endpoints"][1]["cert"], Value::Null);
    assert_eq!(v["endpoints"][1]["error"], Value::Null);
    assert_eq!(v["endpoints"][1]["provider"], Value::Null);
}

#[test]
fn an_older_report_without_optional_fields_still_loads() {
    let r: Report = serde_json::from_value(older_report()).expect("older reports stay readable");
    let e = &r.endpoints[0];
    assert!(e.cert.is_none() && e.error.is_none() && e.provider.is_none());
    assert_eq!((e.db.as_str(), e.plaintext), ("", false));
    assert!(r.locks[0].extra.is_none());
    assert_eq!(r.locks[0].data_years, 10.0, "an integer lifetime reads as a float");
    let run = &r.engines[0];
    assert_eq!((run.note.as_str(), run.target.as_str(), run.left_out, run.detail.as_str()), ("", "", 0, ""));
    // and it is written back in today's shape
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["endpoints"][0]["db"], json!(""));
    assert_eq!(v["engines"][0]["left_out"], json!(0));
}

#[test]
fn explicit_nulls_read_as_missing_optional_values() {
    let mut v = older_report();
    v["endpoints"][0]["cert"] = Value::Null;
    v["endpoints"][0]["provider"] = Value::Null;
    v["locks"][0]["extra"] = Value::Null;
    let r: Report = serde_json::from_value(v).unwrap();
    assert!(r.endpoints[0].cert.is_none() && r.endpoints[0].provider.is_none() && r.locks[0].extra.is_none());
}

#[test]
fn unknown_fields_from_a_newer_agent_are_ignored() {
    let mut v = older_report();
    v["agent_version"] = json!("9.9.9");
    v["locks"][0]["confidence"] = json!(0.9);
    v["endpoints"][0]["alpn"] = json!(["h2"]);
    v["counts"]["blocked"] = json!(3);
    let r: Report = serde_json::from_value(v).expect("extra fields do not break an upload");
    assert_eq!(r.locks.len(), 1);
}

#[test]
fn a_report_missing_required_parts_is_rejected() {
    for field in ["locks", "counts", "target", "score"] {
        let mut v = older_report();
        v.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<Report>(v).is_err(), "a report without {field}");
    }
    let mut v = older_report();
    v["locks"][0].as_object_mut().unwrap().remove("priority");
    assert!(serde_json::from_value::<Report>(v).is_err(), "a lock without a priority");
}

#[test]
fn wrongly_typed_values_are_rejected() {
    let cases: [(&str, &str, Value); 4] = [
        ("locks", "priority", json!("Urgent")),
        ("locks", "rank", json!(-1)),
        ("endpoints", "port", json!(70000)),
        ("locks", "data_years", json!("ten")),
    ];
    for (list, field, bad) in cases {
        let mut v = older_report();
        v[list][0][field] = bad.clone();
        assert!(serde_json::from_value::<Report>(v).is_err(), "{list}.{field} = {bad}");
    }
    let mut v = older_report();
    v["score"] = json!(-5);
    assert!(serde_json::from_value::<Report>(v).is_err(), "a negative score");
}

#[test]
fn text_that_needs_escaping_survives_the_round_trip() {
    let mut r = sample_report();
    let nasty = "quote \" backslash \\ newline \n tab \t nul \u{0} </script><b>é 鍵 🔐";
    r.target = nasty.into();
    r.locks[0].title = nasty.into();
    r.locks[0].places[0].path = nasty.into();
    r.notes = vec![nasty.into()];
    let s = serde_json::to_string(&r).unwrap();
    assert!(s.contains(r#"quote \" backslash \\ newline \n tab \t nul \u0000"#), "control characters are escaped");
    let back: Report = serde_json::from_str(&s).unwrap();
    assert_eq!((back.target.as_str(), back.locks[0].title.as_str(), back.locks[0].places[0].path.as_str(), back.notes[0].as_str()),
        (nasty, nasty, nasty, nasty));
}

#[test]
fn a_report_from_the_decision_model_survives_storage() {
    let mut e = Endpoint::new("api.example.com", 443, "TLS 1.3");
    e.kx = "X25519".into();
    let mut pq = Endpoint::new("pq.example.com", 443, "TLS 1.3");
    pq.kx = "X25519MLKEM768".into();
    pq.pq = true;
    let eps = vec![e, pq];
    let locks = crate::rules::decide(crate::rules::endpoint_findings(&eps), Some(3.5));
    let r = Report { target: "example.com".into(), when: "now".into(), mode: "check".into(), counts: crate::rules::counts(&locks),
        score: crate::rules::score(&locks), findings: 2, endpoints: eps, locks, engines: vec![], notes: vec![] };
    let back = round_trip(&r);
    assert_eq!(serde_json::to_value(&back).unwrap(), serde_json::to_value(&r).unwrap());
    assert_eq!(back.locks.iter().map(|l| l.priority).collect::<Vec<_>>(), r.locks.iter().map(|l| l.priority).collect::<Vec<_>>());
    assert_eq!(back.locks[0].data_years, 3.5);
}

#[tokio::test]
async fn the_dashboard_accepts_an_older_report_upload() {
    let t = crate::testkit::TestApp::new();
    let (uid, cookie) = t.user("owner@example.com");
    let (_, key, view) = t.workspace(uid, "Older agents");
    let r = t.post_json("/api/upload", &older_report(), Some(&key)).await;
    assert_eq!(r.status, axum::http::StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["ok"], json!(true));
    let page = t.get(&format!("/app/w/{view}/locks"), Some(&cookie)).await;
    assert_eq!(page.status, axum::http::StatusCode::OK);
    assert!(page.body.contains("api.example.com"), "the stored scan reads back");
}

// ---------------------------------------------------------------- properties

fn arb_text() -> impl Strategy<Value = String> {
    prop_oneof![".{0,24}", "[ -~]{0,24}", Just(String::new())]
}

fn arb_prio() -> impl Strategy<Value = Prio> {
    proptest::sample::select(ALL.to_vec())
}

fn arb_lock() -> impl Strategy<Value = Lock> {
    (arb_text(), arb_text(), 0usize..50, arb_prio(), any::<bool>(), (0.0f32..1000.0), proptest::option::of(arb_text()), proptest::collection::vec(arb_text(), 0..3))
        .prop_map(|(id, title, rank, priority, flag, data_years, extra, paths)| Lock {
            id, rank, title: title.clone(), what: title.clone(), algorithm: title.clone(),
            places: paths.into_iter().map(|p| Place { kind: "Code".into(), path: p, how: "h".into() }).collect(),
            internet_facing: flag, data_years, assumed: !flag, priority, fix: "Upgrade".into(), action: title.clone(),
            hits: vec![Hit { rule: "R1".into(), title: title.clone(), detail: title.clone(), effect: title }], extra,
        })
}

fn arb_endpoint() -> impl Strategy<Value = Endpoint> {
    (arb_text(), any::<u16>(), arb_text(), any::<bool>(), proptest::option::of(arb_text()), any::<u64>(), proptest::option::of((arb_text(), -1000i32..10000)))
        .prop_map(|(host, port, kx, flag, error, ms, cert)| {
            let mut e = Endpoint::new(&host, port, &kx);
            e.kx = kx;
            e.pq = flag;
            e.plaintext = !flag;
            e.error = error;
            e.ms = ms;
            e.cert = cert.map(|(s, y)| CertInfo { subject: s, not_after_year: y, ..Default::default() });
            e
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn any_report_round_trips_through_json(target in arb_text(), locks in proptest::collection::vec(arb_lock(), 0..6),
                                           endpoints in proptest::collection::vec(arb_endpoint(), 0..4), score in 0u32..=100,
                                           notes in proptest::collection::vec(arb_text(), 0..3)) {
        let r = Report { target, when: "w".into(), mode: "scan".into(), endpoints, findings: locks.len(), score, counts: Counts::default(),
                         locks, engines: vec![EngineRun::default()], notes };
        let s = serde_json::to_string(&r).unwrap();
        let back: Report = serde_json::from_str(&s).unwrap();
        prop_assert_eq!(serde_json::to_value(&back).unwrap(), serde_json::to_value(&r).unwrap());
        for (a, b) in back.locks.iter().zip(&r.locks) {
            prop_assert_eq!(a.data_years.to_bits(), b.data_years.to_bits(), "lifetimes survive exactly");
        }
    }

    #[test]
    fn priorities_read_back_as_themselves(p in arb_prio()) {
        let s = serde_json::to_string(&p).unwrap();
        prop_assert_eq!(serde_json::from_str::<Prio>(&s).unwrap(), p);
        prop_assert!(p.up() <= p);
    }
}
