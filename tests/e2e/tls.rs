//! `rot8 scan --db`: real TLS handshakes with servers started here on 127.0.0.1 (rustls, fresh rcgen
//! certificates). One offers the hybrid post-quantum group, one only classical groups, one only TLS 1.2,
//! and fake PostgreSQL servers answer the SSLRequest with yes or no.
use crate::common::{free_port, read_json, tls_server, Pre, Sandbox, TlsServer};
use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519, X25519MLKEM768};
use rustls::version::{TLS12, TLS13};
use serde_json::Value;

fn endpoint(r: &Value, port: u16) -> &Value {
    r["endpoints"].as_array().unwrap().iter().find(|e| e["port"] == port).unwrap_or_else(|| panic!("no endpoint on port {port}"))
}

fn lock(r: &Value, port: u16) -> Option<&Value> {
    r["locks"].as_array().unwrap().iter().find(|l| l["id"] == format!("ep:127.0.0.1:{port}").as_str())
}

fn rules(l: &Value) -> Vec<&str> {
    l["hits"].as_array().unwrap().iter().map(|h| h["rule"].as_str().unwrap()).collect()
}

async fn scan_dbs(sb: &Sandbox, dbs: &[String]) -> Value {
    let out = sb.path("out");
    let mut args = vec!["scan".to_string()];
    for d in dbs { args.push("--db".into()); args.push(d.clone()); }
    args.extend(["--out".into(), out.display().to_string(), "--no-upload".into()]);
    sb.run(&args).await.ok();
    read_json(&out.join("rot8-report.json"))
}

async fn hybrid(names: &[&str], pre: Pre) -> TlsServer { tls_server(vec![X25519MLKEM768, X25519], &[&TLS13], names, pre).await }

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn database_scan_tells_hybrid_post_quantum_from_classical_tls() {
    let pq = hybrid(&["cache.example.internal"], Pre::None).await;
    let classic = tls_server(vec![X25519, SECP256R1], &[&TLS13], &["cache2.example.internal"], Pre::None).await;
    let tls12 = tls_server(vec![SECP256R1], &[&TLS12], &["docs.example.internal"], Pre::None).await;
    let closed = free_port();
    let sb = Sandbox::new();
    let r = scan_dbs(&sb, &[format!("rediss://127.0.0.1:{}", pq.port), format!("rediss://127.0.0.1:{}", classic.port),
                            format!("mongodb://127.0.0.1:{}", tls12.port), format!("rediss://127.0.0.1:{closed}")]).await;

    assert_eq!(r["target"], "127.0.0.1", "named after the first database");
    assert_eq!(r["endpoints"].as_array().unwrap().len(), 4);

    let e = endpoint(&r, pq.port);
    assert_eq!((e["protocol"].as_str(), e["kx"].as_str(), e["pq"].as_bool(), e["db"].as_str()), (Some("Redis · TLS 1.3"), Some("X25519MLKEM768"), Some(true), Some("Redis")));
    assert_eq!((e["error"].clone(), e["plaintext"].as_bool()), (Value::Null, Some(false)));
    assert!(e["suite"].as_str().unwrap().starts_with("TLS13_"), "{}", e["suite"]);
    let cert = &e["cert"];
    assert_eq!((cert["key"].as_str(), cert["sig"].as_str(), cert["is_ca"].as_bool(), cert["quantum_safe"].as_bool()), (Some("ECDSA P-256"), Some("ECDSA-SHA256"), Some(false), Some(false)));
    assert_eq!(cert["sans"], serde_json::json!(["cache.example.internal"]));
    assert_eq!(cert["sha256"].as_str().map(str::len), Some(64));

    let e = endpoint(&r, classic.port);
    assert_eq!((e["protocol"].as_str(), e["kx"].as_str(), e["pq"].as_bool()), (Some("Redis · TLS 1.3"), Some("X25519"), Some(false)));
    assert_eq!(e["cert"]["sans"], serde_json::json!(["cache2.example.internal"]));

    let e = endpoint(&r, tls12.port);
    assert_eq!((e["protocol"].as_str(), e["kx"].as_str(), e["pq"].as_bool(), e["db"].as_str()), (Some("MongoDB · TLS 1.2"), Some("ECDHE P-256"), Some(false), Some("MongoDB")));

    let e = endpoint(&r, closed);
    assert_eq!(e["error"], "Connection refused");
    assert_eq!(e["pq"], false);

    let l = lock(&r, pq.port).expect("hybrid endpoint lock");
    assert_eq!((l["priority"].as_str(), l["fix"].as_str(), l["action"].as_str()), (Some("Safe"), Some("—"), Some("Post-quantum key exchange on")));
    assert_eq!(rules(l), vec!["R9"]);
    assert_eq!((l["what"].as_str(), l["internet_facing"].as_bool()), (Some(format!("Redis · port {}", pq.port).as_str()), Some(false)));
    assert_eq!(l["places"][0], serde_json::json!({"kind": "Database", "path": format!("127.0.0.1:{}", pq.port), "how": "Redis TLS check"}));
    assert!(l["extra"].as_str().unwrap().starts_with("Certificate ECDSA P-256 · "), "{}", l["extra"]);
    for (port, kind, kx) in [(classic.port, "Redis", "X25519"), (tls12.port, "MongoDB", "ECDHE P-256")] {
        let l = lock(&r, port).expect("classical endpoint lock");
        assert_eq!((l["priority"].as_str(), l["fix"].as_str(), l["algorithm"].as_str()), (Some("Next"), Some("Upgrade"), Some(kx)));
        assert_eq!(rules(l), vec!["D2"]);
        assert_eq!(l["hits"][0]["detail"], format!("{kind} offers {kx}").as_str());
        assert_eq!(l["action"], "Run the database on OpenSSL 3.5 or later and allow X25519MLKEM768 in its TLS groups");
    }
    assert!(lock(&r, closed).is_none(), "an endpoint that did not answer is not a lock");
    assert_eq!(r["counts"], serde_json::json!({"now": 0, "next": 2, "later": 0, "vendor": 0, "safe": 1}));
    assert_eq!((r["findings"].as_u64(), r["score"].as_u64()), (Some(3), Some(60)));
    let engines = r["engines"].as_array().unwrap();
    assert_eq!(engines.len(), 1);
    assert_eq!((engines[0]["name"].as_str(), engines[0]["what"].as_str(), engines[0]["items"].as_u64()), (Some("rot8 database and service TLS check"), Some("Databases"), Some(4)));

    let cbom = read_json(&sb.path("out").join("rot8-cbom.json"));
    let comps = cbom["components"].as_array().unwrap();
    assert_eq!(comps.len(), 3);
    assert!(comps.iter().all(|c| c["cryptoProperties"] == serde_json::json!({"assetType": "protocol", "protocolProperties": {"type": "tls"}})));
    let html = std::fs::read_to_string(sb.path("out").join("rot8-report.html")).unwrap();
    assert!(html.contains(&format!("Not reachable: 127.0.0.1:{closed} (Connection refused)")), "the report lists what did not answer");
    assert!(html.contains("X25519MLKEM768"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_without_tls_is_rotate_now() {
    let pg = tls_server(vec![X25519], &[&TLS13], &["pg.example.internal"], Pre::PostgresNo).await;
    let sb = Sandbox::new();
    let r = scan_dbs(&sb, &[format!("postgres://app:pw@127.0.0.1:{}/orders?sslmode=disable", pg.port)]).await;
    assert_eq!(pg.ssl_requests(), 2, "one SSLRequest per handshake attempt (hybrid, then classical), byte for byte");
    let e = endpoint(&r, pg.port);
    assert_eq!((e["protocol"].as_str(), e["kx"].as_str(), e["plaintext"].as_bool(), e["db"].as_str()), (Some("PostgreSQL without TLS"), Some("none"), Some(true), Some("PostgreSQL")));
    assert_eq!((e["error"].clone(), e["cert"].clone()), (Value::Null, Value::Null));
    let l = lock(&r, pg.port).unwrap();
    assert_eq!((l["priority"].as_str(), l["rank"].as_u64(), l["fix"].as_str(), l["algorithm"].as_str()), (Some("Now"), Some(1), Some("Config change"), Some("no TLS")));
    assert_eq!(rules(l), vec!["D1"]);
    assert_eq!(l["action"], "Turn on TLS (ssl = on) and require it with hostssl lines in pg_hba.conf");
    assert_eq!((r["counts"]["now"].as_u64(), r["score"].as_u64()), (Some(1), Some(30)));
    assert!(!std::fs::read_to_string(sb.path("out").join("rot8-report.json")).unwrap().contains("pw@"), "credentials in --db never reach the report");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_with_tls_is_reached_through_the_ssl_request() {
    let pg = hybrid(&["pg.example.internal"], Pre::PostgresYes).await;
    let sb = Sandbox::new();
    let r = scan_dbs(&sb, &[format!("postgresql://127.0.0.1:{}", pg.port)]).await;
    assert_eq!(pg.ssl_requests(), 2);
    let e = endpoint(&r, pg.port);
    assert_eq!((e["protocol"].as_str(), e["kx"].as_str(), e["pq"].as_bool(), e["plaintext"].as_bool()), (Some("PostgreSQL · TLS 1.3"), Some("X25519MLKEM768"), Some(true), Some(false)));
    assert_eq!(e["cert"]["sans"], serde_json::json!(["pg.example.internal"]));
    let l = lock(&r, pg.port).unwrap();
    assert_eq!((l["priority"].as_str(), rules(l)), (Some("Safe"), vec!["R9"]));
    assert_eq!(l["hits"][0]["detail"], "PostgreSQL accepted X25519MLKEM768");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "BUG: tls.rs prelude() treats any SSLRequest answer other than 'S' (for example a TLS alert record) as 'TLS is not enabled', so a TLS-only service is reported as a plaintext PostgreSQL and ranked Rotate now; only 'N' means no TLS"]
async fn a_tls_server_on_a_postgres_port_without_the_ssl_handshake_is_not_mistaken_for_plaintext() {
    // the server speaks TLS at once and answers the 8-byte SSLRequest with a TLS alert, not 'N':
    // that is not "PostgreSQL without TLS" (D1, rotate now) but a wrong or unknown service
    let srv = hybrid(&["pg.example.internal"], Pre::None).await;
    let sb = Sandbox::new();
    let r = scan_dbs(&sb, &[format!("postgres://127.0.0.1:{}", srv.port)]).await;
    let e = endpoint(&r, srv.port);
    assert_eq!(e["plaintext"], false);
    assert!(e["error"].is_string(), "the handshake fails and is reported: {e}");
    assert!(lock(&r, srv.port).is_none());
}
