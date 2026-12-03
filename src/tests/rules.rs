//! Tests for `rules` (a child module of it, so private items are reachable via `super::`).
//! Every decision is taken as of a fixed year (`NOW`) so the core rule does not move with the clock.
use super::*;
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const NOW: i32 = 2026;
const DOC: &str = include_str!("../../docs/decision-model.md");
const SOURCE: &str = include_str!("../rules.rs");

// ---------------------------------------------------------------- builders

fn tls(host: &str, protocol: &str, kx: &str, pq: bool) -> Endpoint {
    let mut e = Endpoint::new(host, 443, protocol);
    e.kx = kx.into();
    e.pq = pq;
    e
}

fn managed(mut e: Endpoint, provider: &str) -> Endpoint {
    e.provider = Some(provider.into());
    e.managed = true;
    e
}

fn legacy(host: &str) -> Endpoint {
    let mut e = Endpoint::new(host, 443, "Legacy TLS");
    e.error = Some("No TLS 1.2 ECDHE or TLS 1.3: legacy RSA key exchange or an old protocol".into());
    e
}

fn ssh(host: &str, kx: &str, pq: bool) -> Endpoint {
    let mut e = Endpoint::new(host, 22, "SSH");
    e.kx = kx.into();
    e.pq = pq;
    e
}

fn db(kind: &str, port: u16, kx: &str, pq: bool, plaintext: bool) -> Endpoint {
    let mut e = Endpoint::new("db.example.internal", port, &format!("{kind} · TLS 1.3"));
    e.db = kind.into();
    e.kx = kx.into();
    e.pq = pq;
    e.plaintext = plaintext;
    e
}

fn cert(key: &str, not_after: &str) -> CertInfo {
    CertInfo {
        subject: "CN=api.example.com".into(), issuer: "CN=Example Test CA".into(), key: key.into(), sig: "sha256WithRSAEncryption".into(),
        not_after: not_after.into(), not_after_year: not_after[..4].parse().unwrap(), ..Default::default()
    }
}

/// The one finding an endpoint becomes.
fn from(e: Endpoint) -> Finding {
    let mut v = endpoint_findings(&[e]);
    assert_eq!(v.len(), 1, "one finding per reachable endpoint");
    v.remove(0)
}

/// A repository finding (not internet-facing) at its own place.
fn found(key: &str, class: Class) -> Finding {
    Finding {
        key: key.into(), title: key.into(), what: format!("what {key}"), algorithm: "RSA 2048".into(),
        place: Place { kind: "Code".into(), path: format!("repo/{key}"), how: "test".into() }, internet_facing: false, class, extra: None,
    }
}

fn at(mut f: Finding, path: &str) -> Finding {
    f.place.path = path.into();
    f
}

/// An nginx server block for `host`, shaped like the files scanner makes it.
fn nginx(host: &str, pq: bool, tls13: bool, curve: Option<&str>) -> Finding {
    Finding {
        key: format!("ep:{host}:443"), title: host.into(), what: "TLS server config (nginx)".into(),
        algorithm: curve.map(|c| c.replace(':', " · ")).unwrap_or_else(|| "OpenSSL default groups".into()),
        place: Place { kind: "Config".into(), path: format!("repo/deploy/{host}.conf:12"), how: "nginx config".into() },
        internet_facing: true, class: Class::TlsConfig { pq, tls13, line: curve.map(|c| format!("ssl_ecdh_curve {c};")) },
        extra: Some("ssl_protocols TLSv1.2 TLSv1.3".into()),
    }
}

fn certificate(is_ca: bool, year: i32, quantum_safe: bool) -> Finding {
    found(&format!("cert:CN=Example Root|{year}-06-30"), Class::Certificate { is_ca, year, quantum_safe })
}

fn mail(provider: &str, mx: &str) -> Finding {
    Finding {
        key: format!("mx:{provider}"), title: format!("Email · {provider}"), what: format!("Mail exchanger {mx}"), algorithm: "SMTP TLS".into(),
        place: Place { kind: "Outside".into(), path: mx.into(), how: "DNS MX record".into() }, internet_facing: true,
        class: Class::VendorService { provider: provider.into() }, extra: None,
    }
}

fn lock(priority: Prio, fix: &str) -> Lock {
    Lock {
        id: String::new(), rank: 0, title: String::new(), what: String::new(), algorithm: String::new(), places: vec![], internet_facing: false,
        data_years: ASSUMED_YEARS, assumed: true, priority, fix: fix.into(), action: String::new(), hits: vec![], extra: None,
    }
}

fn decide_one_in(now: i32, f: Finding, years: Option<f32>) -> Lock {
    let mut v = decide_in(now, vec![f], years);
    assert_eq!(v.len(), 1);
    v.remove(0)
}

fn decide_one(f: Finding, years: Option<f32>) -> Lock {
    decide_one_in(NOW, f, years)
}

fn rule_ids(l: &Lock) -> Vec<&str> {
    l.hits.iter().map(|h| h.rule.as_str()).collect()
}

fn fired<'a>(l: &'a Lock, rule: &str) -> &'a Hit {
    l.hits.iter().find(|h| h.rule == rule).unwrap_or_else(|| panic!("{rule} did not fire: {:?}", rule_ids(l)))
}

fn verdict(l: &Lock) -> (Prio, &str) {
    (l.priority, l.fix.as_str())
}

fn paths(l: &Lock) -> Vec<&str> {
    l.places.iter().map(|p| p.path.as_str()).collect()
}

/// One finding for every branch of the decision model.
fn corpus() -> Vec<Finding> {
    let mut sig = found("code:repo/sign.go:RSA", Class::CodeSignature);
    sig.what = "Creates RSA keys".into();
    vec![
        from(tls("pq.example.com", "TLS 1.3", "X25519MLKEM768", true)),
        from(tls("api.example.com", "TLS 1.3", "X25519", false)),
        from(tls("old.example.com", "TLS 1.2", "secp256r1", false)),
        from(legacy("legacy.example.com")),
        from(managed(tls("www.example.com", "TLS 1.3", "X25519", false), "Example Cloud")),
        nginx("edge.example.com", false, true, Some("X25519:prime256v1")),
        from(tls("edge.example.com", "TLS 1.3", "X25519", false)),
        nginx("status.example.com", true, true, Some("X25519MLKEM768:X25519")),
        nginx("intranet.example.com", false, false, None),
        mail("Example Mail", "mx1.example.com"),
        found("imgtls:registry.example.com/web:1", Class::ImageTls { capable: true, summary: "OpenSSL 3.5.1".into() }),
        found("imgtls:registry.example.com/api:1", Class::ImageTls { capable: false, summary: "OpenSSL 3.0.13".into() }),
        from(db("PostgreSQL", 5432, "none", false, true)),
        from(db("MySQL", 3306, "X25519", false, false)),
        from(db("Redis", 6380, "X25519MLKEM768", true, false)),
        found("dbconn:repo/.env:redis://cache.example.internal:6379", Class::DbConn { kind: "Redis".into() }),
        from(ssh("bastion.example.com", "curve25519-sha256", false)),
        from(ssh("jump.example.com", "mlkem768x25519-sha256", true)),
        found("sshcfg:repo/etc/sshd_config", Class::SshConfig { pq: false }),
        certificate(true, 2035, false),
        certificate(false, 2027, false),
        certificate(true, 2040, true),
        found("key:repo/pki/server.key", Class::PrivateKey),
        found("code:repo/vault.py:RSA encryption", Class::CodeEncryption),
        found("code:repo/kx.go:ECDH", Class::CodeKeyExchange),
        found("code:repo/auth.ts:JWT RSA/ECDSA", Class::CodeToken),
        sig,
    ]
}

// ---------------------------------------------------------------- endpoints become findings

#[test]
fn tls_endpoint_becomes_an_internet_facing_finding_keyed_by_host_and_port() {
    let mut e = tls("api.example.com", "TLS 1.3", "X25519", false);
    e.cert = Some(cert("RSA 2048", "2027-03-01"));
    let f = from(e);
    assert_eq!(f.key, "ep:api.example.com:443");
    assert_eq!(f.title, "api.example.com");
    assert_eq!(f.what, "TLS 1.3 key exchange · port 443");
    assert_eq!(f.algorithm, "X25519");
    assert_eq!((f.place.kind.as_str(), f.place.path.as_str(), f.place.how.as_str()), ("Outside", "api.example.com:443", "TLS check (rustls)"));
    assert!(f.internet_facing);
    assert_eq!(f.class, Class::TlsEndpoint { protocol: "TLS 1.3".into(), pq: false, legacy: false, managed: None });
    assert_eq!(f.extra.as_deref(), Some("Certificate RSA 2048 · CN=Example Test CA · valid to 2027-03-01"));
}

#[test]
fn unreachable_endpoints_are_dropped_but_legacy_tls_is_kept() {
    let mut down = tls("down.example.com", "", "", false);
    down.error = Some("Connection refused".into());
    let fs = endpoint_findings(&[down, legacy("old.example.com")]);
    assert_eq!(fs.len(), 1);
    assert_eq!(fs[0].key, "ep:old.example.com:443");
    assert_eq!(fs[0].what, "Legacy TLS key exchange · port 443");
    assert_eq!(fs[0].algorithm, "unknown", "no key exchange was negotiated");
    assert_eq!(fs[0].class, Class::TlsEndpoint { protocol: "Legacy TLS".into(), pq: false, legacy: true, managed: None });
}

#[test]
fn endpoint_without_a_protocol_name_is_described_as_tls() {
    assert_eq!(from(tls("api.example.com", "", "X25519", false)).what, "TLS key exchange · port 443");
}

#[test]
fn a_detected_provider_counts_only_when_the_platform_runs_tls() {
    let mut e = tls("www.example.com", "TLS 1.3", "X25519", false);
    e.provider = Some("Example CDN".into());
    e.managed = false;
    assert!(matches!(from(e.clone()).class, Class::TlsEndpoint { managed: None, .. }));
    e.managed = true;
    assert!(matches!(from(e).class, Class::TlsEndpoint { managed: Some(ref p), .. } if p == "Example CDN"));
}

#[test]
fn ssh_endpoint_finding_names_the_port_and_keeps_the_host_key() {
    let mut e = ssh("bastion.example.com", "curve25519-sha256", false);
    e.cert = Some(CertInfo { key: "ssh-ed25519".into(), ..Default::default() });
    let f = from(e);
    assert_eq!(f.key, "ep:bastion.example.com:22");
    assert_eq!(f.what, "SSH key exchange · port 22");
    assert_eq!(f.algorithm, "curve25519-sha256");
    assert_eq!((f.place.kind.as_str(), f.place.how.as_str()), ("Outside", "SSH check"));
    assert!(f.internet_facing);
    assert_eq!(f.class, Class::SshEndpoint { pq: false });
    assert_eq!(f.extra.as_deref(), Some("ssh-ed25519"));
}

#[test]
fn database_endpoint_finding_is_internal_and_names_the_engine() {
    let mut e = db("PostgreSQL", 5432, "X25519", false, false);
    e.cert = Some(cert("ECDSA P-256", "2027-01-31"));
    let f = from(e);
    assert_eq!(f.key, "ep:db.example.internal:5432");
    assert_eq!(f.title, "db.example.internal");
    assert_eq!(f.what, "PostgreSQL · port 5432");
    assert_eq!(f.algorithm, "X25519");
    assert_eq!((f.place.kind.as_str(), f.place.path.as_str(), f.place.how.as_str()), ("Database", "db.example.internal:5432", "PostgreSQL TLS check"));
    assert!(!f.internet_facing);
    assert_eq!(f.class, Class::DbEndpoint { kind: "PostgreSQL".into(), tls: true, pq: false });
    assert_eq!(f.extra.as_deref(), Some("Certificate ECDSA P-256 · CN=Example Test CA · valid to 2027-01-31"));
}

#[test]
fn plaintext_database_finding_says_no_tls() {
    let f = from(db("Redis", 6379, "none", false, true));
    assert_eq!(f.algorithm, "no TLS");
    assert_eq!(f.class, Class::DbEndpoint { kind: "Redis".into(), tls: false, pq: false });
}

// ---------------------------------------------------------------- TLS endpoints: R9, R1, R2, M1

#[test]
fn hybrid_post_quantum_tls_endpoint_is_safe_and_skips_the_core_rule() {
    let l = decide_one(from(tls("api.example.com", "TLS 1.3", "X25519MLKEM768", true)), None);
    assert_eq!(verdict(&l), (Prio::Safe, "—"));
    assert_eq!(rule_ids(&l), ["R9"]);
    let r9 = fired(&l, "R9");
    assert_eq!((r9.title.as_str(), r9.detail.as_str(), r9.effect.as_str()),
        ("Hybrid post-quantum key exchange already on", "The server accepted X25519MLKEM768", "Sets: Safe"));
    assert_eq!(l.action, "Post-quantum key exchange on");
    assert_eq!(l.rank, 0);
}

#[test]
fn classical_tls13_endpoint_with_the_assumed_lifetime_is_rotate_now_by_r1() {
    let l = decide_one(from(tls("api.example.com", "TLS 1.3", "X25519", false)), None);
    assert_eq!(verdict(&l), (Prio::Now, "Config change"));
    assert_eq!(rule_ids(&l), ["R1", "M1"]);
    let r1 = fired(&l, "R1");
    assert_eq!(r1.title, "Internet-facing key exchange without post-quantum protection");
    assert_eq!(r1.detail, "X25519 only, offered to everyone on port 443");
    let m1 = fired(&l, "M1");
    assert_eq!(m1.title, "Data must stay secret past 2030");
    assert_eq!(m1.detail, "Not answered yet, assuming 10 years, so until 2036");
    assert_eq!(m1.effect, "Raises to: Rotate now");
    assert_eq!(l.action, "Turn on hybrid key exchange (X25519MLKEM768)");
    assert!(l.assumed && l.internet_facing);
    assert_eq!((l.data_years, l.rank), (10.0, 1));
    assert_eq!((l.id.as_str(), l.title.as_str(), l.algorithm.as_str()), ("ep:api.example.com:443", "api.example.com", "X25519"));
}

#[test]
fn classical_tls13_endpoint_whose_data_expires_by_2030_is_next_by_r2() {
    let l = decide_one(from(tls("api.example.com", "TLS 1.3", "X25519", false)), Some(4.0));
    assert_eq!(verdict(&l), (Prio::Next, "Config change"));
    assert_eq!(rule_ids(&l), ["R2", "M1"]);
    let m1 = fired(&l, "M1");
    assert_eq!(m1.title, "Data expires before 2030");
    assert_eq!(m1.detail, "Must stay secret 4 years, so until 2030");
    assert_eq!(m1.effect, "Keeps: Next");
    assert!(!l.assumed);
    assert_eq!((l.data_years, l.rank), (4.0, 0));
}

#[test]
fn reason_names_the_port_the_endpoint_was_found_on() {
    let mut e = tls("svc.example.internal", "TLS 1.3", "X25519", false);
    e.port = 8443;
    let l = decide_one(from(e), None);
    assert_eq!(fired(&l, "R1").detail, "X25519 only, offered to everyone on port 8443");
}

#[test]
fn core_rule_threshold_is_strictly_after_the_planning_year() {
    let p = |now: i32, years: Option<f32>| decide_one_in(now, from(tls("api.example.com", "TLS 1.3", "X25519", false)), years).priority;
    assert_eq!(p(2026, Some(4.0)), Prio::Next, "2026 + 4 = 2030 is not past 2030");
    assert_eq!(p(2026, Some(3.99)), Prio::Next);
    assert_eq!(p(2026, Some(4.01)), Prio::Now, "just past 2030");
    assert_eq!(p(2030, Some(0.0)), Prio::Next);
    assert_eq!(p(2031, Some(0.0)), Prio::Now, "after the planning year even data that expires today is at risk");
}

#[test]
fn assumed_ten_year_lifetime_puts_every_year_after_2020_at_risk() {
    let p = |now: i32| decide_one_in(now, from(tls("api.example.com", "TLS 1.3", "X25519", false)), None).priority;
    assert_eq!(p(2020), Prio::Next);
    assert_eq!(p(2021), Prio::Now);
    assert_eq!(p(NOW), Prio::Now);
}

#[test]
fn core_rule_names_a_year_that_agrees_with_its_verdict_for_fractional_lifetimes() {
    let l = decide_one(from(tls("api.example.com", "TLS 1.3", "X25519", false)), Some(4.5));
    assert_eq!(l.priority, Prio::Now);
    assert_eq!(fired(&l, "M1").title, "Data must stay secret past 2030");
    assert_eq!(fired(&l, "M1").detail, "Must stay secret 4.5 years, so until 2031");
    let l = decide_one(from(tls("api.example.com", "TLS 1.3", "X25519", false)), Some(3.5));
    assert_eq!(l.priority, Prio::Next);
    assert_eq!(fired(&l, "M1").detail, "Must stay secret 3.5 years, so until 2030");
}

#[test]
fn huge_or_infinite_data_lifetimes_rotate_now_without_panicking() {
    for years in [1e10, f32::MAX, f32::INFINITY] {
        let l = decide_one(from(tls("api.example.com", "TLS 1.3", "X25519", false)), Some(years));
        assert_eq!(l.priority, Prio::Now, "{years}");
        assert!(l.data_years.is_finite(), "{years} must stay a JSON number");
        assert!(serde_json::from_str::<Lock>(&serde_json::to_string(&l).unwrap()).is_ok(), "{years} must round-trip");
    }
}

#[test]
fn nan_lifetime_counts_as_not_answered_and_negative_as_zero() {
    let l = decide_one(from(tls("api.example.com", "TLS 1.3", "X25519", false)), Some(f32::NAN));
    assert!(l.assumed);
    assert_eq!((l.priority, l.data_years), (Prio::Now, ASSUMED_YEARS));
    let l = decide_one(from(tls("api.example.com", "TLS 1.3", "X25519", false)), Some(-5.0));
    assert!(!l.assumed);
    assert_eq!((l.priority, l.data_years), (Prio::Next, 0.0));
    assert_eq!(fired(&l, "M1").detail, "Must stay secret 0 years, so until 2026");
}

// ---------------------------------------------------------------- R10: TLS 1.2 and legacy

#[test]
fn tls12_endpoint_goes_one_level_up_and_needs_an_upgrade() {
    let l = decide_one(from(tls("old.example.com", "TLS 1.2", "secp256r1", false)), Some(1.0));
    assert_eq!(verdict(&l), (Prio::Now, "Upgrade"), "R2 sets Next, R10 raises it");
    assert_eq!(rule_ids(&l), ["R2", "M1", "R10"]);
    let r10 = fired(&l, "R10");
    assert_eq!((r10.title.as_str(), r10.detail.as_str(), r10.effect.as_str()),
        ("TLS 1.2 or older, or RSA key transport", "Negotiated TLS 1.2", "One level up"));
    assert_eq!(l.action, "Move to TLS 1.3, then turn on hybrid key exchange");
    assert_eq!(l.rank, 1);
}

#[test]
fn tls12_endpoint_at_risk_stays_rotate_now() {
    let l = decide_one(from(tls("old.example.com", "TLS 1.2", "secp256r1", false)), None);
    assert_eq!(verdict(&l), (Prio::Now, "Upgrade"));
    assert_eq!(rule_ids(&l), ["R1", "M1", "R10"]);
}

#[test]
fn legacy_tls_endpoint_is_retired() {
    let l = decide_one(from(legacy("legacy.example.com")), None);
    assert_eq!(verdict(&l), (Prio::Now, "Retire"));
    assert_eq!(rule_ids(&l), ["R1", "M1", "R10"]);
    assert_eq!(fired(&l, "R10").detail, "Negotiated a legacy handshake");
    assert_eq!(fired(&l, "R1").detail, "unknown only, offered to everyone on port 443");
    assert_eq!(l.action, "Retire or upgrade: no modern key exchange");
    assert_eq!(score(&[l]), 0);
}

// ---------------------------------------------------------------- R8: platforms and vendors

#[test]
fn platform_managed_endpoint_goes_to_the_vendor() {
    let l = decide_one(from(managed(tls("www.example.com", "TLS 1.3", "X25519", false), "Example Cloud")), None);
    assert_eq!(verdict(&l), (Prio::Vendor, "Ask vendor"));
    assert_eq!(rule_ids(&l), ["R8"], "the core rule is not run for what you cannot change");
    let r8 = fired(&l, "R8");
    assert_eq!((r8.title.as_str(), r8.detail.as_str(), r8.effect.as_str()),
        ("Run by a platform: you cannot set its TLS key exchange", "Served by Example Cloud", "Sets: Vendor"));
    assert_eq!(l.action, "Ask Example Cloud when it will offer hybrid post-quantum key exchange");
    assert_eq!(l.rank, 0);
}

#[test]
fn platform_managed_tls12_endpoint_still_goes_to_the_vendor() {
    let l = decide_one(from(managed(tls("www.example.com", "TLS 1.2", "secp256r1", false), "Example Cloud")), None);
    assert_eq!(verdict(&l), (Prio::Vendor, "Ask vendor"));
    assert_eq!(rule_ids(&l), ["R8"]);
}

#[test]
fn platform_managed_endpoint_with_hybrid_post_quantum_is_safe() {
    let l = decide_one(from(managed(tls("www.example.com", "TLS 1.3", "X25519MLKEM768", true), "Example Cloud")), None);
    assert_eq!(verdict(&l), (Prio::Safe, "—"));
    assert_eq!(rule_ids(&l), ["R9"]);
}

#[test]
fn a_provider_that_does_not_run_tls_leaves_the_fix_with_you() {
    let mut e = tls("www.example.com", "TLS 1.3", "X25519", false);
    e.provider = Some("Example Cloud".into());
    let l = decide_one(from(e), None);
    assert_eq!(verdict(&l), (Prio::Now, "Config change"));
    assert_eq!(rule_ids(&l), ["R1", "M1"]);
}

#[test]
fn hosted_email_goes_to_the_vendor() {
    let l = decide_one(mail("Example Mail", "mx1.example.com"), None);
    assert_eq!(verdict(&l), (Prio::Vendor, "Ask vendor"));
    assert_eq!(rule_ids(&l), ["R8"]);
    let r8 = fired(&l, "R8");
    assert_eq!((r8.title.as_str(), r8.detail.as_str()), ("Service run by a vendor", "Mail exchanger mx1.example.com is handled by Example Mail"));
    assert_eq!(l.action, "Ask Example Mail for its post-quantum plan for this service");
}

#[test]
fn mail_exchangers_of_one_provider_merge_into_one_vendor_lock() {
    let locks = decide_in(NOW, vec![mail("Example Mail", "mx1.example.com"), mail("Example Mail", "mx2.example.com")], None);
    assert_eq!(locks.len(), 1);
    assert_eq!(paths(&locks[0]), ["mx1.example.com", "mx2.example.com"]);
}

// ---------------------------------------------------------------- F2 and proxy configs

#[test]
fn live_endpoint_with_its_proxy_config_in_the_repo_is_a_quick_win() {
    let fs = vec![nginx("api.example.com", false, true, Some("X25519:prime256v1")), from(tls("api.example.com", "TLS 1.3", "X25519", false))];
    let locks = decide_in(NOW, fs, None);
    assert_eq!(locks.len(), 1, "the config and the endpoint are the same lock");
    let l = &locks[0];
    assert_eq!(verdict(l), (Prio::Now, "Quick win"));
    assert_eq!(rule_ids(l), ["R1", "M1", "F2"]);
    let f2 = fired(l, "F2");
    assert_eq!((f2.title.as_str(), f2.detail.as_str(), f2.effect.as_str()),
        ("The fix is a config change on a supported proxy", "Config found in your repository", "Quick win"));
    assert_eq!(l.action, "Turn on hybrid key exchange (X25519MLKEM768)");
    assert_eq!((l.what.as_str(), l.algorithm.as_str()), ("TLS 1.3 key exchange · port 443", "X25519"), "the live endpoint leads");
    assert_eq!(paths(l), ["repo/deploy/api.example.com.conf:12", "api.example.com:443"]);
    assert_eq!(score(&locks), 30);
}

#[test]
fn proxy_config_without_an_ecdh_curve_line_is_a_config_change_not_a_quick_win() {
    let fs = vec![nginx("api.example.com", false, true, None), from(tls("api.example.com", "TLS 1.3", "X25519", false))];
    let l = decide_in(NOW, fs, None).remove(0);
    assert_eq!(verdict(&l), (Prio::Now, "Config change"));
    assert_eq!(rule_ids(&l), ["R1", "M1"]);
}

#[test]
fn tls12_endpoint_with_a_proxy_config_needs_an_upgrade_first() {
    let fs = vec![nginx("old.example.com", false, true, Some("X25519")), from(tls("old.example.com", "TLS 1.2", "secp256r1", false))];
    let l = decide_in(NOW, fs, None).remove(0);
    assert_eq!(verdict(&l), (Prio::Now, "Upgrade"));
    assert_eq!(rule_ids(&l), ["R1", "M1", "R10"]);
}

#[test]
fn proxy_config_with_the_hybrid_group_is_safe() {
    let l = decide_one(nginx("status.example.com", true, true, Some("X25519MLKEM768:X25519")), None);
    assert_eq!(verdict(&l), (Prio::Safe, "—"));
    assert_eq!(rule_ids(&l), ["R9"]);
    assert_eq!(fired(&l, "R9").detail, "ssl_ecdh_curve includes X25519MLKEM768");
    assert_eq!(l.action, "Post-quantum key exchange on");
}

#[test]
fn internet_facing_proxy_config_without_hybrid_is_a_rotate_now_quick_win() {
    let l = decide_one(nginx("edge.example.com", false, true, Some("X25519:prime256v1")), None);
    assert_eq!(verdict(&l), (Prio::Now, "Quick win"));
    assert_eq!(rule_ids(&l), ["R1", "M1", "F2"]);
    assert_eq!(fired(&l, "R1").title, "TLS server config without post-quantum key exchange");
    assert_eq!(fired(&l, "R1").detail, "X25519 · prime256v1");
    assert_eq!(fired(&l, "F2").title, "The fix is a config change");
    assert_eq!(fired(&l, "F2").detail, "Needs OpenSSL 3.5 or later in the server");
    assert_eq!(l.action, "Change to: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;");
}

#[test]
fn proxy_config_without_a_server_name_is_next_and_skips_the_core_rule() {
    let mut f = nginx("default", false, true, None);
    f.key = "cfg:repo/deploy/default.conf".into();
    f.internet_facing = false;
    let l = decide_one(f, None);
    assert_eq!(verdict(&l), (Prio::Next, "Quick win"));
    assert_eq!(rule_ids(&l), ["R2", "F2"]);
    assert_eq!(l.action, "Add: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;");
}

#[test]
fn proxy_config_without_tls13_goes_one_level_up() {
    let mut f = nginx("default", false, false, None);
    f.key = "cfg:repo/deploy/default.conf".into();
    f.internet_facing = false;
    let l = decide_one(f, None);
    assert_eq!(verdict(&l), (Prio::Now, "Quick win"));
    assert_eq!(rule_ids(&l), ["R2", "R10", "F2"]);
    assert_eq!((fired(&l, "R10").title.as_str(), fired(&l, "R10").detail.as_str()), ("TLS 1.2 or older", "ssl_protocols has no TLSv1.3"));
}

// ---------------------------------------------------------------- SSH

#[test]
fn ssh_endpoint_with_post_quantum_kex_is_safe() {
    let l = decide_one(from(ssh("jump.example.com", "mlkem768x25519-sha256", true)), None);
    assert_eq!(verdict(&l), (Prio::Safe, "—"));
    assert_eq!(rule_ids(&l), ["R9"]);
    assert_eq!(fired(&l, "R9").detail, "mlkem768x25519 or sntrup761x25519 offered");
}

#[test]
fn classical_ssh_endpoint_is_rotate_now_with_an_openssh_upgrade() {
    let l = decide_one(from(ssh("bastion.example.com", "curve25519-sha256", false)), None);
    assert_eq!(verdict(&l), (Prio::Now, "Upgrade"));
    assert_eq!(rule_ids(&l), ["R1", "M1"]);
    assert_eq!(fired(&l, "R1").title, "SSH key exchange without post-quantum protection");
    assert_eq!(fired(&l, "R1").detail, "Offers curve25519-sha256");
    assert_eq!(l.action, "Enable mlkem768x25519-sha256 (OpenSSH 9.9 or later)");
}

#[test]
fn classical_ssh_endpoint_with_short_lived_data_is_next() {
    let l = decide_one(from(ssh("bastion.example.com", "curve25519-sha256", false)), Some(2.0));
    assert_eq!(verdict(&l), (Prio::Next, "Upgrade"));
    assert_eq!(rule_ids(&l), ["R2", "M1"]);
}

#[test]
fn sshd_config_in_a_repository_is_next_without_the_core_rule() {
    let l = decide_one(found("sshcfg:repo/etc/sshd_config", Class::SshConfig { pq: false }), None);
    assert_eq!(verdict(&l), (Prio::Next, "Upgrade"));
    assert_eq!(rule_ids(&l), ["R2"]);
    let l = decide_one(found("sshcfg:repo/etc/sshd_config", Class::SshConfig { pq: true }), None);
    assert_eq!(verdict(&l), (Prio::Safe, "—"));
    assert_eq!(rule_ids(&l), ["R9"]);
}

// ---------------------------------------------------------------- databases: D1, D2, D3

#[test]
fn database_without_tls_is_rotate_now_with_an_engine_specific_fix() {
    for (kind, action) in [
        ("PostgreSQL", "Turn on TLS (ssl = on) and require it with hostssl lines in pg_hba.conf"),
        ("MySQL", "Turn on TLS and set require_secure_transport = ON"),
        ("Redis", "Serve TLS on tls-port and close the plaintext port"),
        ("MongoDB", "Set net.tls.mode: requireTLS"),
    ] {
        // the data lifetime does not soften a database that answers in plaintext
        let l = decide_one(from(db(kind, 5432, "none", false, true)), Some(0.5));
        assert_eq!(verdict(&l), (Prio::Now, "Config change"), "{kind}");
        assert_eq!(rule_ids(&l), ["D1"], "{kind}");
        let d1 = fired(&l, "D1");
        assert_eq!(d1.title, "Database accepts connections without TLS");
        assert_eq!(d1.detail, format!("{kind} answered in plaintext"));
        assert_eq!(d1.effect, "Sets: Rotate now");
        assert_eq!(l.action, action);
        assert_eq!(l.algorithm, "no TLS");
        assert!(!l.internet_facing);
        assert_eq!(l.rank, 1);
    }
}

#[test]
fn database_with_classical_tls_is_next_with_an_upgrade() {
    let l = decide_one(from(db("PostgreSQL", 5432, "X25519", false, false)), None);
    assert_eq!(verdict(&l), (Prio::Next, "Upgrade"));
    assert_eq!(rule_ids(&l), ["D2"]);
    assert_eq!(fired(&l, "D2").title, "Database TLS without post-quantum key exchange");
    assert_eq!(fired(&l, "D2").detail, "PostgreSQL offers X25519");
    assert_eq!(l.action, "Run the database on OpenSSL 3.5 or later and allow X25519MLKEM768 in its TLS groups");
}

#[test]
fn database_with_hybrid_tls_is_safe() {
    let l = decide_one(from(db("MySQL", 3306, "X25519MLKEM768", true, false)), None);
    assert_eq!(verdict(&l), (Prio::Safe, "—"));
    assert_eq!(rule_ids(&l), ["R9"]);
    assert_eq!(fired(&l, "R9").detail, "MySQL accepted X25519MLKEM768");
}

#[test]
fn database_that_only_speaks_legacy_tls_names_an_unknown_key_exchange() {
    let mut e = db("PostgreSQL", 5432, "", false, false);
    e.protocol = "Legacy TLS".into();
    e.error = Some("No TLS 1.2 ECDHE or TLS 1.3: legacy RSA key exchange or an old protocol".into());
    let l = decide_one(from(e), None);
    assert_eq!(l.algorithm, "unknown");
    assert_eq!(fired(&l, "D2").detail, "PostgreSQL offers unknown");
}

#[test]
fn connection_string_without_tls_is_next_with_an_engine_specific_fix() {
    for (kind, action) in [
        ("PostgreSQL", "Add sslmode=verify-full to the connection string"),
        ("MySQL", "Add ssl-mode=VERIFY_IDENTITY (or tls=true)"),
        ("Redis", "Use rediss:// (TLS) instead of redis://"),
        ("MongoDB", "Add tls=true to the connection string"),
    ] {
        let l = decide_one(found("dbconn:repo/.env:db.example.internal", Class::DbConn { kind: kind.into() }), None);
        assert_eq!(verdict(&l), (Prio::Next, "Config change"), "{kind}");
        assert_eq!(rule_ids(&l), ["D3"]);
        assert_eq!(fired(&l, "D3").title, "Database connection string without TLS");
        assert_eq!(fired(&l, "D3").detail, format!("{kind} connection that does not require TLS"));
        assert_eq!(l.action, action);
    }
}

// ---------------------------------------------------------------- images: R9, R11

#[test]
fn image_whose_tls_library_can_do_hybrid_is_safe() {
    let l = decide_one(found("imgtls:registry.example.com/web:1", Class::ImageTls { capable: true, summary: "OpenSSL 3.5.1 offers X25519MLKEM768".into() }), None);
    assert_eq!(verdict(&l), (Prio::Safe, "—"));
    assert_eq!(rule_ids(&l), ["R9"]);
    assert_eq!(fired(&l, "R9").title, "The image's TLS library can offer hybrid post-quantum key exchange");
    assert_eq!(fired(&l, "R9").detail, "OpenSSL 3.5.1 offers X25519MLKEM768");
    assert_eq!(l.action, "Turn on X25519MLKEM768 in the server config if it is not on");
}

#[test]
fn image_with_openssl_older_than_3_5_is_next_by_r11() {
    let l = decide_one(found("imgtls:registry.example.com/api:1", Class::ImageTls { capable: false, summary: "OpenSSL 3.0.13".into() }), None);
    assert_eq!(verdict(&l), (Prio::Next, "Upgrade"));
    assert_eq!(rule_ids(&l), ["R11"]);
    let r11 = fired(&l, "R11");
    assert_eq!((r11.title.as_str(), r11.detail.as_str(), r11.effect.as_str()),
        ("The image's TLS library cannot offer hybrid post-quantum key exchange", "OpenSSL 3.0.13", "Sets: Next"));
    assert_eq!(l.action, "Move to a base image with OpenSSL 3.5 or later (or a runtime that bundles it)");
}

// ---------------------------------------------------------------- certificates: R4, R7, R9

#[test]
fn ca_valid_past_2030_is_a_rotate_now_project_by_r4() {
    let l = decide_one(certificate(true, 2035, false), None);
    assert_eq!(verdict(&l), (Prio::Now, "Project"));
    assert_eq!(rule_ids(&l), ["R4"]);
    let r4 = fired(&l, "R4");
    assert_eq!((r4.title.as_str(), r4.detail.as_str(), r4.effect.as_str()),
        ("Root or intermediate CA on RSA or ECC, valid past 2030", "Valid until 2035", "Sets: Rotate now"));
    assert_eq!(l.action, "Plan a post-quantum CA (ML-DSA) and a re-issue of everything it signs");
    assert_eq!(score(&[l]), 0);
}

#[test]
fn ca_expiring_in_2030_just_misses_r4_and_is_later() {
    let l = decide_one(certificate(true, 2030, false), None);
    assert_eq!(verdict(&l), (Prio::Later, "Planned"));
    assert_eq!(rule_ids(&l), ["R7"]);
    assert_eq!(fired(&l, "R7").title, "Certificate signature on RSA or ECC");
    assert_eq!(fired(&l, "R7").detail, "Valid until 2030; post-quantum certificates are not widely supported yet");
    assert_eq!(l.action, "Re-issue with a post-quantum certificate when your CA supports it");
    assert_eq!(decide_one(certificate(true, 2031, false), None).priority, Prio::Now, "one year later it is R4");
}

#[test]
fn leaf_certificate_valid_past_2030_is_later_by_r7() {
    let l = decide_one(certificate(false, 2040, false), None);
    assert_eq!(verdict(&l), (Prio::Later, "Planned"));
    assert_eq!(rule_ids(&l), ["R7"]);
}

#[test]
fn short_lived_and_expired_certificates_are_later() {
    for year in [2020, 2026, 2027] {
        let l = decide_one(certificate(false, year, false), None);
        assert_eq!(verdict(&l), (Prio::Later, "Planned"), "{year}");
        assert_eq!(fired(&l, "R7").detail, format!("Valid until {year}; post-quantum certificates are not widely supported yet"));
    }
}

#[test]
fn post_quantum_certificate_is_safe_even_as_a_long_lived_ca() {
    let mut f = certificate(true, 2040, true);
    f.algorithm = "ML-DSA-65".into();
    let l = decide_one(f, None);
    assert_eq!(verdict(&l), (Prio::Safe, "—"));
    assert_eq!(rule_ids(&l), ["R9"]);
    assert_eq!((fired(&l, "R9").title.as_str(), fired(&l, "R9").detail.as_str()), ("Post-quantum certificate", "ML-DSA-65"));
    assert_eq!(l.action, "Already post-quantum");
}

#[test]
fn certificate_verdicts_do_not_depend_on_the_data_lifetime() {
    assert_eq!(verdict(&decide_one(certificate(true, 2035, false), Some(0.0))), (Prio::Now, "Project"));
    assert_eq!(verdict(&decide_one(certificate(false, 2035, false), Some(50.0))), (Prio::Later, "Planned"));
    assert!(!rule_ids(&decide_one(certificate(true, 2035, false), None)).contains(&"M1"));
}

// ---------------------------------------------------------------- keys and code: S1, R5, R6, R7

#[test]
fn private_key_in_a_repository_is_next_by_s1() {
    let l = decide_one(found("key:repo/pki/server.key", Class::PrivateKey), None);
    assert_eq!(verdict(&l), (Prio::Next, "Code change"));
    assert_eq!(rule_ids(&l), ["S1"]);
    let s1 = fired(&l, "S1");
    assert_eq!((s1.title.as_str(), s1.detail.as_str(), s1.effect.as_str()),
        ("Private key stored in a repository", "Anyone with read access can use it; move it to a secret store", "Sets: Next"));
    assert_eq!(l.action, "Move to a secret store, rotate it, and plan its post-quantum replacement");
}

#[test]
fn rsa_encryption_of_stored_data_is_next_when_the_data_outlives_2030() {
    let mut f = found("code:repo/vault.py:RSA encryption", Class::CodeEncryption);
    f.what = "Encrypts data with RSA".into();
    let l = decide_one(f, None);
    assert_eq!(verdict(&l), (Prio::Next, "Code change"));
    assert_eq!(rule_ids(&l), ["R5", "M1"]);
    let r5 = fired(&l, "R5");
    assert_eq!((r5.title.as_str(), r5.detail.as_str(), r5.effect.as_str()), ("RSA or ECC protecting stored data", "Encrypts data with RSA", "Sets: Next"));
    assert_eq!(fired(&l, "M1").effect, "Raises to: Next", "the core rule raises stored data to Next, not to Rotate now");
    assert_eq!(l.action, "Move to ML-KEM (hybrid) envelope encryption");
}

#[test]
fn rsa_encryption_of_short_lived_data_is_later() {
    let l = decide_one(found("code:repo/vault.py:RSA encryption", Class::CodeEncryption), Some(1.0));
    assert_eq!(verdict(&l), (Prio::Later, "Code change"));
    assert_eq!(fired(&l, "R5").effect, "Sets: Later");
    assert_eq!(fired(&l, "M1").effect, "Keeps: Later");
}

#[test]
fn key_agreement_in_code_follows_the_core_rule() {
    let l = decide_one(found("code:repo/kx.go:ECDH", Class::CodeKeyExchange), None);
    assert_eq!(verdict(&l), (Prio::Next, "Code change"));
    assert_eq!(rule_ids(&l), ["R5", "M1"]);
    assert_eq!(fired(&l, "R5").title, "Key agreement in application code");
    assert_eq!(l.action, "Add ML-KEM in hybrid with the current curve");
    assert_eq!(verdict(&decide_one(found("code:repo/kx.go:ECDH", Class::CodeKeyExchange), Some(2.0))), (Prio::Later, "Code change"));
}

#[test]
fn signed_tokens_in_code_are_later_by_r7() {
    let l = decide_one(found("code:repo/auth.ts:JWT RSA/ECDSA", Class::CodeToken), None);
    assert_eq!(verdict(&l), (Prio::Later, "Planned"));
    assert_eq!(rule_ids(&l), ["R7"]);
    assert_eq!(fired(&l, "R7").title, "Short-lived tokens signed with RSA or ECC");
    assert_eq!(l.action, "Plan ML-DSA signing once your token libraries support it");
}

#[test]
fn signatures_in_code_are_later_by_r6() {
    let l = decide_one(found("code:repo/sign.go:RSA", Class::CodeSignature), None);
    assert_eq!(verdict(&l), (Prio::Later, "Planned"));
    assert_eq!(rule_ids(&l), ["R6"]);
    assert_eq!(fired(&l, "R6").title, "RSA or ECC signatures in code");
    assert_eq!(l.action, "Plan ML-DSA, starting with anything that signs long-lived artefacts");
}

#[test]
fn core_rule_effect_names_the_level_the_lock_gets() {
    for years in [None, Some(1.0)] {
        for l in decide_in(NOW, corpus(), years) {
            let Some(m1) = l.hits.iter().find(|h| h.rule == "M1") else { continue };
            if l.hits.iter().any(|h| h.rule == "R10") { continue; } // R10 raises again after M1
            let level = m1.effect.trim_start_matches("Raises to: ").trim_start_matches("Keeps: ");
            assert_eq!(level, l.priority.label(), "{}: {:?}", l.id, m1);
        }
    }
}

// ---------------------------------------------------------------- merging findings into locks

#[test]
fn the_same_certificate_committed_twice_merges_into_one_lock_with_both_places() {
    let a = at(certificate(true, 2035, false), "repo/pki/root.pem");
    let b = at(certificate(true, 2035, false), "repo/deploy/root.pem");
    let locks = decide_in(NOW, vec![a, b], None);
    assert_eq!(locks.len(), 1);
    assert_eq!(locks[0].id, "cert:CN=Example Root|2035-06-30");
    assert_eq!(paths(&locks[0]), ["repo/pki/root.pem", "repo/deploy/root.pem"]);
}

#[test]
fn findings_at_the_same_place_are_listed_once() {
    let f = found("key:repo/pki/server.key", Class::PrivateKey);
    let locks = decide_in(NOW, vec![f.clone(), f.clone(), f], None);
    assert_eq!(locks.len(), 1);
    assert_eq!(paths(&locks[0]), ["repo/key:repo/pki/server.key"]);
}

#[test]
fn distinct_keys_stay_separate_locks() {
    let locks = decide_in(NOW, vec![certificate(true, 2035, false), certificate(true, 2036, false), found("key:repo/a.key", Class::PrivateKey)], None);
    assert_eq!(locks.len(), 3);
    let ids: BTreeSet<&str> = locks.iter().map(|l| l.id.as_str()).collect();
    assert_eq!(ids, BTreeSet::from(["cert:CN=Example Root|2035-06-30", "cert:CN=Example Root|2036-06-30", "key:repo/a.key"]));
}

#[test]
fn a_lock_is_internet_facing_when_any_of_its_findings_is() {
    let inside = at(certificate(false, 2027, false), "repo/a.pem");
    let mut outside = at(certificate(false, 2027, false), "repo/b.pem");
    outside.internet_facing = true;
    assert!(decide_in(NOW, vec![inside.clone(), outside], None)[0].internet_facing);
    assert!(!decide_in(NOW, vec![inside], None)[0].internet_facing);
}

#[test]
fn a_live_endpoint_leads_its_lock_whatever_the_input_order() {
    let cfg = nginx("api.example.com", true, true, Some("X25519MLKEM768"));
    let ep = from(tls("api.example.com", "TLS 1.3", "X25519", false));
    for fs in [vec![cfg.clone(), ep.clone()], vec![ep, cfg]] {
        let l = decide_in(NOW, fs, None).remove(0);
        assert_eq!(l.what, "TLS 1.3 key exchange · port 443");
        assert_eq!(l.algorithm, "X25519");
        assert_eq!(l.priority, Prio::Now, "what the server really offers beats what the config says");
    }
}

#[test]
fn the_detail_line_comes_from_the_lead_finding() {
    let mut e = tls("api.example.com", "TLS 1.3", "X25519", false);
    e.cert = Some(cert("RSA 2048", "2027-03-01"));
    let fs = vec![nginx("api.example.com", false, true, Some("X25519")), from(e)];
    let l = decide_in(NOW, fs, None).remove(0);
    assert_eq!(l.extra.as_deref(), Some("Certificate RSA 2048 · CN=Example Test CA · valid to 2027-03-01"));
}

#[test]
fn the_detail_line_falls_back_to_any_finding_that_has_one() {
    let fs = vec![from(tls("api.example.com", "TLS 1.3", "X25519", false)), nginx("api.example.com", false, true, Some("X25519"))];
    let l = decide_in(NOW, fs, None).remove(0);
    assert_eq!(l.extra.as_deref(), Some("ssl_protocols TLSv1.2 TLSv1.3"));
}

// ---------------------------------------------------------------- ordering and ranks

#[test]
fn locks_are_ordered_by_priority() {
    let fs = vec![
        from(tls("pq.example.com", "TLS 1.3", "X25519MLKEM768", true)),
        mail("Example Mail", "mx1.example.com"),
        found("code:repo/sign.go:RSA", Class::CodeSignature),
        found("key:repo/pki/server.key", Class::PrivateKey),
        certificate(true, 2035, false),
    ];
    let order: Vec<Prio> = decide_in(NOW, fs, None).iter().map(|l| l.priority).collect();
    assert_eq!(order, [Prio::Now, Prio::Next, Prio::Later, Prio::Vendor, Prio::Safe]);
}

#[test]
fn within_a_priority_internet_facing_locks_come_first() {
    let mut conn = found("dbconn:repo/.env:aaa", Class::DbConn { kind: "Redis".into() });
    conn.title = "aaa".into();
    let fs = vec![conn, from(tls("zzz.example.com", "TLS 1.3", "X25519", false))];
    let locks = decide_in(NOW, fs, Some(1.0));
    assert!(locks.iter().all(|l| verdict(l) == (Prio::Next, "Config change")));
    assert_eq!(locks.iter().map(|l| l.title.as_str()).collect::<Vec<_>>(), ["zzz.example.com", "aaa"]);
}

#[test]
fn within_a_priority_smaller_fixes_come_first() {
    let fs = vec![
        from(legacy("a.example.com")),
        from(tls("b.example.com", "TLS 1.2", "secp256r1", false)),
        from(tls("c.example.com", "TLS 1.3", "X25519", false)),
        nginx("d.example.com", false, true, Some("X25519")),
    ];
    let fixes: Vec<String> = decide_in(NOW, fs, None).iter().map(|l| l.fix.clone()).collect();
    assert_eq!(fixes, ["Quick win", "Config change", "Upgrade", "Retire"]);

    let fs = vec![certificate(true, 2035, false), from(db("Redis", 6379, "none", false, true))];
    let fixes: Vec<String> = decide_in(NOW, fs, None).iter().map(|l| l.fix.clone()).collect();
    assert_eq!(fixes, ["Config change", "Project"]);
}

#[test]
fn fix_sizes_rank_from_quick_win_to_asking_a_vendor() {
    let order = ["Quick win", "Config change", "Upgrade", "Code change", "Retire", "Project", "Planned", "Ask vendor"];
    for w in order.windows(2) {
        assert!(fix_order(w[0]) < fix_order(w[1]), "{} before {}", w[0], w[1]);
    }
    assert_eq!(fix_order("—"), fix_order("Planned"));
    assert_eq!(fix_order("anything else"), fix_order("Planned"));
}

#[test]
fn full_ties_break_on_title_then_lock_id() {
    let mut b = found("code:repo/b.rs:RSA", Class::CodeSignature);
    b.title = "b.rs".into();
    let mut a = found("code:repo/z/a.rs:RSA", Class::CodeSignature);
    a.title = "a.rs".into();
    let titles: Vec<String> = decide_in(NOW, vec![b, a], None).iter().map(|l| l.title.clone()).collect();
    assert_eq!(titles, ["a.rs", "b.rs"], "the title wins over the id");

    let mut two = found("code:svc2/main.rs:RSA", Class::CodeSignature);
    two.title = "main.rs".into();
    let mut one = found("code:svc1/main.rs:RSA", Class::CodeSignature);
    one.title = "main.rs".into();
    let ids: Vec<String> = decide_in(NOW, vec![two, one], None).iter().map(|l| l.id.clone()).collect();
    assert_eq!(ids, ["code:svc1/main.rs:RSA", "code:svc2/main.rs:RSA"]);
}

#[test]
fn only_rotate_now_locks_are_numbered_in_order() {
    let locks = decide_in(NOW, corpus(), None);
    let now: Vec<usize> = locks.iter().filter(|l| l.priority == Prio::Now).map(|l| l.rank).collect();
    assert_eq!(now, (1..=now.len()).collect::<Vec<_>>());
    assert!(locks.iter().filter(|l| l.priority != Prio::Now).all(|l| l.rank == 0));
    assert!(now.len() >= 5);
}

#[test]
fn the_whole_corpus_ranks_as_expected() {
    let got: Vec<(String, Prio, String)> = decide_in(NOW, corpus(), None).into_iter().map(|l| (l.id, l.priority, l.fix)).collect();
    let want: Vec<(&str, Prio, &str)> = vec![
        ("ep:edge.example.com:443", Prio::Now, "Quick win"),
        ("ep:intranet.example.com:443", Prio::Now, "Quick win"),
        ("ep:api.example.com:443", Prio::Now, "Config change"),
        ("ep:bastion.example.com:22", Prio::Now, "Upgrade"),
        ("ep:old.example.com:443", Prio::Now, "Upgrade"),
        ("ep:legacy.example.com:443", Prio::Now, "Retire"),
        ("ep:db.example.internal:5432", Prio::Now, "Config change"),
        ("cert:CN=Example Root|2035-06-30", Prio::Now, "Project"),
        ("dbconn:repo/.env:redis://cache.example.internal:6379", Prio::Next, "Config change"),
        ("ep:db.example.internal:3306", Prio::Next, "Upgrade"),
        ("imgtls:registry.example.com/api:1", Prio::Next, "Upgrade"),
        ("sshcfg:repo/etc/sshd_config", Prio::Next, "Upgrade"),
        ("code:repo/kx.go:ECDH", Prio::Next, "Code change"),
        ("code:repo/vault.py:RSA encryption", Prio::Next, "Code change"),
        ("key:repo/pki/server.key", Prio::Next, "Code change"),
        ("cert:CN=Example Root|2027-06-30", Prio::Later, "Planned"),
        ("code:repo/auth.ts:JWT RSA/ECDSA", Prio::Later, "Planned"),
        ("code:repo/sign.go:RSA", Prio::Later, "Planned"),
        ("mx:Example Mail", Prio::Vendor, "Ask vendor"),
        ("ep:www.example.com:443", Prio::Vendor, "Ask vendor"),
        ("ep:jump.example.com:22", Prio::Safe, "—"),
        ("ep:pq.example.com:443", Prio::Safe, "—"),
        ("ep:status.example.com:443", Prio::Safe, "—"),
        ("cert:CN=Example Root|2040-06-30", Prio::Safe, "—"),
        ("ep:db.example.internal:6380", Prio::Safe, "—"),
        ("imgtls:registry.example.com/web:1", Prio::Safe, "—"),
    ];
    let want: Vec<(String, Prio, String)> = want.into_iter().map(|(a, p, f)| (a.to_string(), p, f.to_string())).collect();
    assert_eq!(got, want);
}

// ---------------------------------------------------------------- score and counts

#[test]
fn no_locks_scores_100_and_counts_nothing() {
    assert_eq!(score(&[]), 100);
    let c = counts(&[]);
    assert_eq!((c.now, c.next, c.later, c.vendor, c.safe), (0, 0, 0, 0, 0));
}

#[test]
fn each_priority_scores_its_documented_points() {
    assert_eq!(score(&[lock(Prio::Safe, "—")]), 100);
    assert_eq!(score(&[lock(Prio::Later, "Planned")]), 70);
    assert_eq!(score(&[lock(Prio::Vendor, "Ask vendor")]), 50);
    assert_eq!(score(&[lock(Prio::Next, "Upgrade")]), 40);
    assert_eq!(score(&[lock(Prio::Next, "Code change")]), 40, "only Rotate now scores by the fix");
}

#[test]
fn rotate_now_scores_by_the_size_of_the_fix() {
    for (fix, points) in [("Quick win", 30), ("Config change", 30), ("Upgrade", 15), ("Code change", 10), ("Project", 0), ("Retire", 0)] {
        assert_eq!(score(&[lock(Prio::Now, fix)]), points, "{fix}");
    }
}

#[test]
fn score_is_the_rounded_average_over_locks() {
    assert_eq!(score(&[lock(Prio::Safe, "—"), lock(Prio::Now, "Upgrade")]), 58, "57.5 rounds up");
    assert_eq!(score(&[lock(Prio::Later, "Planned"), lock(Prio::Next, "Upgrade"), lock(Prio::Now, "Project")]), 37, "110 / 3");
    assert_eq!(score(&[lock(Prio::Safe, "—"), lock(Prio::Safe, "—"), lock(Prio::Now, "Retire")]), 67, "200 / 3");
    assert_eq!(score(&[lock(Prio::Vendor, "Ask vendor"), lock(Prio::Next, "Upgrade")]), 45);
}

#[test]
fn counts_tally_each_priority() {
    let locks = decide_in(NOW, corpus(), None);
    let c = counts(&locks);
    assert_eq!((c.now, c.next, c.later, c.vendor, c.safe), (8, 7, 3, 2, 6));
    assert_eq!(c.now + c.next + c.later + c.vendor + c.safe, locks.len());
    // Rotate now: 30 + 30 + 30 + 15 + 15 + 0 + 30 + 0 = 150; then 7 × 40, 3 × 70, 2 × 50 and 6 × 100
    assert_eq!(score(&locks), ((150 + 280 + 210 + 100 + 600) as f32 / 26.0).round() as u32);
}

// ---------------------------------------------------------------- clock

#[test]
fn calendar_year_changes_exactly_at_midnight_utc_on_new_year() {
    let mut start: u64 = 0; // seconds at 1 January of `year`, 00:00 UTC
    for year in 1970..=2200 {
        assert_eq!(year_of(start), year, "start of {year}");
        if year > 1970 {
            assert_eq!(year_of(start - 1), year - 1, "last second of {}", year - 1);
        }
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        assert_eq!(year_of(start + if leap { 366 } else { 365 } * 86_400 - 1), year, "end of {year}");
        start += if leap { 366 } else { 365 } * 86_400;
    }
}

#[test]
fn known_instants_fall_in_their_calendar_year() {
    assert_eq!(year_of(0), 1970);
    assert_eq!(year_of(951_782_400), 2000, "29 February 2000");
    assert_eq!(year_of(1_735_689_599), 2024, "31 December 2024, 23:59:59 UTC");
    assert_eq!(year_of(1_735_689_600), 2025);
    assert_eq!(year_of(1_893_455_999), 2029);
    assert_eq!(year_of(1_893_456_000), 2030);
}

// ---------------------------------------------------------------- docs/decision-model.md

/// The rules table of the doc: rule id → its "Then" column.
fn doc_rules() -> BTreeMap<String, String> {
    DOC.lines().filter_map(|line| {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let id = *cells.get(1)?;
        let is_id = id.len() >= 2 && id.as_bytes()[0].is_ascii_uppercase() && id[1..].bytes().all(|b| b.is_ascii_digit());
        is_id.then(|| (id.to_string(), cells.get(3).unwrap_or(&"").to_string()))
    }).collect()
}

/// Rule ids written as string literals in the decision code (tests excluded).
fn code_rules() -> BTreeSet<String> {
    let code = SOURCE.split("#[cfg(test)]").next().unwrap();
    regex::Regex::new(r#""([A-Z][0-9]{1,2})""#).unwrap().captures_iter(code).map(|c| c[1].to_string()).collect()
}

#[test]
fn every_documented_rule_exists_in_the_code_and_back() {
    let doc: BTreeSet<String> = doc_rules().into_keys().collect();
    assert!(doc.len() >= 16, "the rules table was not read: {doc:?}");
    assert_eq!(doc, code_rules());
}

#[test]
fn every_rule_in_the_code_fires_for_some_input() {
    let mut fired: BTreeSet<String> = BTreeSet::new();
    for years in [None, Some(1.0)] {
        for l in decide_in(NOW, corpus(), years) { fired.extend(l.hits.into_iter().map(|h| h.rule)); }
    }
    assert_eq!(fired, code_rules());
}

#[test]
fn documented_outcome_matches_the_priority_each_rule_sets() {
    let doc = doc_rules();
    for years in [None, Some(1.0)] {
        for l in decide_in(NOW, corpus(), years) {
            if l.hits.iter().any(|h| h.rule == "R10") { continue; } // R10 moves the outcome one level up
            let lead = &l.hits[0].rule;
            let then = &doc[lead];
            assert!(then.contains(l.priority.label()), "{lead}: docs say {then:?}, code gives {:?} for {}", l.priority.label(), l.id);
        }
    }
}

#[test]
fn documented_score_points_match_the_code() {
    let re = regex::Regex::new(r"(Safe|Later|Vendor|Next) (\d+)").unwrap();
    let points: Vec<(String, u32)> = re.captures_iter(DOC).map(|c| (c[1].to_string(), c[2].parse().unwrap())).collect();
    assert_eq!(points.len(), 4, "{points:?}");
    for (label, p) in points {
        let prio = [Prio::Safe, Prio::Later, Prio::Vendor, Prio::Next].into_iter().find(|x| x.label() == label).unwrap();
        assert_eq!(score(&[lock(prio, "Upgrade")]), p, "{label}");
    }
    let re = regex::Regex::new(r"config change (\d+), upgrade (\d+), code change (\d+), project or retire (\d+)").unwrap();
    let c = re.captures(DOC).expect("the Rotate now points are documented");
    let n = |i: usize| c[i].parse::<u32>().unwrap();
    assert_eq!(score(&[lock(Prio::Now, "Config change")]), n(1));
    assert_eq!(score(&[lock(Prio::Now, "Quick win")]), n(1));
    assert_eq!(score(&[lock(Prio::Now, "Upgrade")]), n(2));
    assert_eq!(score(&[lock(Prio::Now, "Code change")]), n(3));
    assert_eq!(score(&[lock(Prio::Now, "Project")]), n(4));
    assert_eq!(score(&[lock(Prio::Now, "Retire")]), n(4));
}

#[test]
fn documented_planning_year_and_assumed_lifetime_match_the_code() {
    let year = regex::Regex::new(r"planning year is (\d{4})").unwrap().captures(DOC).expect("planning year documented")[1].parse::<i32>().unwrap();
    let years = regex::Regex::new(r"assumes (\d+) years").unwrap().captures(DOC).expect("assumed lifetime documented")[1].parse::<f32>().unwrap();
    assert_eq!((year, years), (PLANNING_YEAR, ASSUMED_YEARS));
}

#[tokio::test]
#[ignore = "BUG: the dashboard's Decision model page (dash.rs rules) has no rows for D1, D2 and D3, which docs/decision-model.md lists"]
async fn dashboard_rules_page_lists_every_documented_rule() {
    let t = crate::testkit::TestApp::new();
    let (uid, cookie) = t.user("owner@example.com");
    let (_, _, view) = t.workspace(uid, "Rules");
    let r = t.get(&format!("/app/w/{view}/rules"), Some(&cookie)).await;
    assert_eq!(r.status, axum::http::StatusCode::OK);
    let missing: Vec<String> = doc_rules().into_keys().filter(|id| !r.body.contains(&format!(">{id}</span>"))).collect();
    assert!(missing.is_empty(), "rules missing from the dashboard: {missing:?}");
}

// ---------------------------------------------------------------- properties

fn arb_class() -> impl Strategy<Value = Class> {
    let kind = prop_oneof![Just("PostgreSQL"), Just("MySQL"), Just("Redis"), Just("MongoDB"), Just("CockroachDB")].prop_map(String::from);
    prop_oneof![
        (prop_oneof![Just("TLS 1.3"), Just("TLS 1.2"), Just("Legacy TLS"), Just("")], any::<bool>(), proptest::option::of(Just("Example Cloud".to_string())))
            .prop_map(|(p, pq, managed)| Class::TlsEndpoint { protocol: p.into(), pq, legacy: p == "Legacy TLS", managed }),
        Just(Class::VendorService { provider: "Example Mail".into() }),
        (any::<bool>(), ".{0,12}").prop_map(|(capable, summary)| Class::ImageTls { capable, summary }),
        (kind.clone(), any::<bool>(), any::<bool>()).prop_map(|(kind, tls, pq)| Class::DbEndpoint { kind, tls, pq }),
        kind.prop_map(|kind| Class::DbConn { kind }),
        any::<bool>().prop_map(|pq| Class::SshEndpoint { pq }),
        (any::<bool>(), any::<bool>(), proptest::option::of("[A-Za-z0-9:]{1,16}")).prop_map(|(pq, tls13, line)| Class::TlsConfig { pq, tls13, line }),
        any::<bool>().prop_map(|pq| Class::SshConfig { pq }),
        (any::<bool>(), 1990i32..2100, any::<bool>()).prop_map(|(is_ca, year, quantum_safe)| Class::Certificate { is_ca, year, quantum_safe }),
        Just(Class::PrivateKey),
        Just(Class::CodeKeyExchange),
        Just(Class::CodeEncryption),
        Just(Class::CodeSignature),
        Just(Class::CodeToken),
    ]
}

fn arb_finding() -> impl Strategy<Value = Finding> {
    (0u8..6, arb_class(), "[a-z.]{0,8}", ".{0,10}", 0u8..4, any::<bool>(), proptest::option::of(".{0,20}")).prop_map(
        |(k, class, title, algorithm, place, internet_facing, extra)| Finding {
            key: format!("ep:h{k}.example.com:{}", 440 + k as u16), title, what: "w".into(), algorithm,
            place: Place { kind: "Code".into(), path: format!("p{place}"), how: "test".into() }, internet_facing, class, extra,
        })
}

fn arb_years() -> impl Strategy<Value = Option<f32>> {
    prop_oneof![
        Just(None),
        (0.0f32..60.0).prop_map(Some),
        any::<f32>().prop_map(Some),
        prop_oneof![Just(f32::NAN), Just(f32::INFINITY), Just(f32::NEG_INFINITY), Just(f32::MAX), Just(-1.0)].prop_map(Some),
    ]
}

/// Findings whose key decides their class (as in real scans), except a proxy config that shares its endpoint's key.
fn templates() -> Vec<Finding> {
    let mut c = corpus();
    let mut e = tls("svc.example.internal", "TLS 1.3", "X25519", false);
    e.port = 8443;
    e.cert = Some(cert("RSA 2048", "2027-03-01"));
    c.push(from(e));
    c
}

fn summary(locks: &[Lock]) -> Vec<String> {
    locks.iter().map(|l| {
        let places: BTreeSet<&str> = l.places.iter().map(|p| p.path.as_str()).collect();
        format!("{}|{:?}|{}|{}|{}|{}|{:?}|{}|{}|{}|{:?}|{:?}", l.id, l.priority, l.rank, l.fix, l.action, l.internet_facing,
            rule_ids(l), l.title, l.what, l.algorithm, places, l.extra)
    }).collect()
}

proptest! {
    // no regression files: a failure prints its minimal input, which goes into a named test
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn decide_keeps_its_invariants_for_any_findings(fs in proptest::collection::vec(arb_finding(), 0..24), years in arb_years(), now in 1990i32..2100) {
        let keys: BTreeSet<String> = fs.iter().map(|f| f.key.clone()).collect();
        let locks = decide_in(now, fs.clone(), years);
        prop_assert_eq!(locks.iter().map(|l| l.id.clone()).collect::<BTreeSet<_>>(), keys.clone());
        prop_assert_eq!(locks.len(), keys.len());
        let known = code_rules();
        for l in &locks {
            prop_assert!(!l.hits.is_empty(), "every lock says why: {}", l.id);
            prop_assert!(l.hits.iter().all(|h| known.contains(&h.rule)));
            let mine: Vec<&Finding> = fs.iter().filter(|f| f.key == l.id).collect();
            let at: BTreeSet<&str> = l.places.iter().map(|p| p.path.as_str()).collect();
            prop_assert_eq!(at.len(), l.places.len(), "places are listed once");
            prop_assert_eq!(at, mine.iter().map(|f| f.place.path.as_str()).collect::<BTreeSet<_>>());
            prop_assert_eq!(l.internet_facing, mine.iter().any(|f| f.internet_facing));
            prop_assert_eq!(l.assumed, years.is_none_or(|y| y.is_nan()));
            prop_assert!(l.data_years.is_finite() && l.data_years >= 0.0);
            prop_assert_eq!(l.priority == Prio::Safe, l.fix == "—");
            prop_assert_eq!(l.priority == Prio::Vendor, l.fix == "Ask vendor");
            prop_assert!(serde_json::from_str::<Lock>(&serde_json::to_string(l).unwrap()).is_ok(), "lock {} must round-trip through JSON", l.id);
        }
        for w in locks.windows(2) {
            let k = |l: &Lock| (l.priority, !l.internet_facing, fix_order(&l.fix));
            prop_assert!(k(&w[0]) <= k(&w[1]), "{} before {}", w[0].id, w[1].id);
        }
        let n_now = locks.iter().filter(|l| l.priority == Prio::Now).count();
        prop_assert_eq!(locks.iter().map(|l| l.rank).collect::<Vec<_>>(), (1..=n_now).chain(std::iter::repeat_n(0, locks.len() - n_now)).collect::<Vec<_>>());
        let c = counts(&locks);
        prop_assert_eq!((c.now, c.next + c.later + c.vendor + c.safe), (n_now, locks.len() - n_now));
        prop_assert!(score(&locks) <= 100);
        prop_assert_eq!(summary(&locks), summary(&decide_in(now, fs, years)), "the same findings give the same answer");
    }

    #[test]
    fn decide_does_not_depend_on_the_order_of_findings(picks in proptest::collection::vec((0usize..28, 0u8..3), 0..30), rot in 0usize..30, years in arb_years()) {
        let t = templates();
        let fs: Vec<Finding> = picks.iter().map(|&(i, p)| {
            let f = t[i % t.len()].clone();
            let path = format!("{}#{p}", f.place.path);
            at(f, &path)
        }).collect();
        let base = summary(&decide_in(NOW, fs.clone(), years));
        let mut rev = fs.clone();
        rev.reverse();
        prop_assert_eq!(&base, &summary(&decide_in(NOW, rev, years)));
        let mut rotated = fs;
        if !rotated.is_empty() { let k = rot % rotated.len(); rotated.rotate_left(k); }
        prop_assert_eq!(&base, &summary(&decide_in(NOW, rotated, years)));
    }

    #[test]
    fn core_rule_rotates_now_exactly_when_data_outlives_the_planning_year(now in 1990i32..2100, years in 0.0f32..80.0) {
        let l = decide_one_in(now, from(tls("api.example.com", "TLS 1.3", "X25519", false)), Some(years));
        let at_risk = now as f32 + years > PLANNING_YEAR as f32;
        prop_assert_eq!(l.priority, if at_risk { Prio::Now } else { Prio::Next });
        prop_assert_eq!(l.hits[0].rule.as_str(), if at_risk { "R1" } else { "R2" });
        let m1 = fired(&l, "M1");
        let until: i32 = m1.detail.rsplit(' ').next().unwrap().parse().unwrap();
        prop_assert_eq!(until > PLANNING_YEAR, at_risk, "{} for {} years from {}", m1.detail, years, now);
        prop_assert_eq!(m1.title.as_str(), if at_risk { "Data must stay secret past 2030" } else { "Data expires before 2030" });
    }

    #[test]
    fn score_is_the_mean_of_the_lock_points(ls in proptest::collection::vec((0usize..5, 0usize..8), 1..40)) {
        let fixes = ["Quick win", "Config change", "Upgrade", "Code change", "Retire", "Project", "Planned", "Ask vendor"];
        let prios = [Prio::Now, Prio::Next, Prio::Later, Prio::Vendor, Prio::Safe];
        let locks: Vec<Lock> = ls.iter().map(|&(p, f)| lock(prios[p], fixes[f])).collect();
        let points = |l: &Lock| -> f64 { match l.priority {
            Prio::Safe => 100.0, Prio::Later => 70.0, Prio::Vendor => 50.0, Prio::Next => 40.0,
            Prio::Now => match l.fix.as_str() { "Quick win" | "Config change" => 30.0, "Upgrade" => 15.0, "Code change" => 10.0, _ => 0.0 },
        } };
        let mean = locks.iter().map(points).sum::<f64>() / locks.len() as f64;
        prop_assert!((score(&locks) as f64 - mean).abs() <= 0.5 + 1e-3, "score {} vs mean {}", score(&locks), mean);
        prop_assert!(score(&locks) <= 100);
    }
}
