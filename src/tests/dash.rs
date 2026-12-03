//! Tests for `dash` (a child module of it, so private items are reachable via `super::`).
//! The web app runs in memory through `crate::testkit::TestApp`; reports come from the crate's own
//! decision model (`crate::build_report`), never hand-written JSON blobs.
use super::*;
use crate::testkit::{form_enc, Resp, TestApp};
use axum::http::{HeaderValue, Method};
use proptest::prelude::*;

// ------------------------------------------------------------------ fixtures (also used by the live and server tests)

/// A public TLS endpoint on 443 as the prober reports it.
pub(crate) fn ep(host: &str, protocol: &str, kx: &str, pq: bool) -> Endpoint {
    let mut e = Endpoint::new(host, 443, protocol);
    e.kx = kx.into();
    e.pq = pq;
    e.ip = "192.0.2.10".into();
    e.found_by = vec!["domain".into()];
    e
}

/// The engine run of an outside check of `domain`. Its target is what a scan's scope is made of.
pub(crate) fn outside_run(domain: &str) -> EngineRun {
    EngineRun { name: "rot8 discovery + TLS probe (rustls + aws-lc-rs)".into(), what: "Outside".into(), status: "ok".into(), items: 1, target: domain.into(), ..Default::default() }
}

/// A report ranked by the crate's decision model from endpoints of `domain`.
pub(crate) fn report(domain: &str, eps: Vec<Endpoint>) -> Report {
    crate::build_report(domain, "scan", eps, vec![], vec![outside_run(domain)], vec![], None)
}

/// Four locks, in rank order: www (rotate now, config change), legacy (rotate now, TLS 1.2 upgrade),
/// cdn (platform-run: vendor), pq (hybrid key exchange on: safe). Score (30+15+50+100)/4 = 49.
pub(crate) fn mixed(domain: &str) -> Report {
    let mut cdn = ep(&format!("cdn.{domain}"), "TLS 1.3", "X25519", false);
    cdn.provider = Some("ExampleCDN".into());
    cdn.managed = true;
    report(domain, vec![ep(&format!("www.{domain}"), "TLS 1.3", "X25519", false), ep(&format!("legacy.{domain}"), "TLS 1.2", "ECDHE P-256", false),
                        cdn, ep(&format!("pq.{domain}"), "TLS 1.3", "X25519MLKEM768", true)])
}

pub(crate) async fn upload(t: &TestApp, key: &str, r: &Report) -> Resp {
    t.post_json("/api/upload", &serde_json::to_value(r).unwrap(), Some(key)).await
}

/// The newest scan id in the database.
pub(crate) fn last_scan(t: &TestApp) -> i64 {
    t.db().lock().unwrap().query_row("SELECT max(id) FROM scans", [], |r| r.get(0)).unwrap()
}

/// A signed-in owner with one workspace.
pub(crate) struct World {
    pub t: TestApp,
    pub uid: i64,
    pub cookie: String,
    pub ws: i64,
    pub key: String,
    pub view: String,
}

pub(crate) fn world() -> World {
    let t = TestApp::new();
    let (uid, cookie) = t.user("owner@example.com");
    let (ws, key, view) = t.workspace(uid, "Example team");
    World { t, uid, cookie, ws, key, view }
}

impl World {
    /// A path inside this workspace.
    pub(crate) fn w(&self, rest: &str) -> String { format!("/app/w/{}{rest}", self.view) }
    pub(crate) async fn get(&self, path: &str) -> Resp { self.t.get(path, Some(&self.cookie)).await }
    /// Uploads with this workspace's key and returns the new scan id.
    pub(crate) async fn upload(&self, r: &Report) -> i64 {
        let res = upload(&self.t, &self.key, r).await;
        assert_eq!(res.status, StatusCode::OK, "upload failed: {}", res.body);
        last_scan(&self.t)
    }
    /// A second user and workspace in the same app.
    pub(crate) fn other(&self, email: &str) -> (i64, String, i64, String, String) {
        let (uid, cookie) = self.t.user(email);
        let (ws, key, view) = self.t.workspace(uid, "Other team");
        (uid, cookie, ws, key, view)
    }
}

pub(crate) const XSS: &str = "<script>alert(\"rot8\")</script>";
pub(crate) const XSS_ATTR: &str = "\"><img src=x onerror=alert(1)>";

/// No raw markup from the payloads made it into the page.
pub(crate) fn assert_escaped(body: &str, page: &str) {
    assert!(!body.contains("<script>alert("), "raw <script> payload on {page}");
    assert!(!body.contains("<img src=x"), "raw <img> payload on {page}");
}

/// The part of `body` from `start` to the next `end` (panics when missing, naming both).
fn between<'a>(body: &'a str, start: &str, end: &str) -> &'a str {
    let i = body.find(start).unwrap_or_else(|| panic!("{start:?} not in page"));
    let rest = &body[i..];
    &rest[..rest.find(end).unwrap_or_else(|| panic!("{end:?} not after {start:?}"))]
}

async fn upload_with(t: &TestApp, headers: &[(&str, &str)], body: Vec<u8>) -> Resp {
    t.send(Method::POST, "/api/upload", headers, body).await
}

fn scan_count(t: &TestApp) -> i64 {
    t.db().lock().unwrap().query_row("SELECT count(*) FROM scans", [], |r| r.get(0)).unwrap()
}

// ------------------------------------------------------------------ /api/upload: who may upload

#[tokio::test]
async fn rejects_upload_without_key() {
    let w = world();
    let r = upload_with(&w.t, &[("content-type", "application/json")], serde_json::to_vec(&mixed("example.com")).unwrap()).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json()["error"], "unknown upload key");
    assert_eq!(scan_count(&w.t), 0);
}

#[tokio::test]
async fn rejects_upload_with_unknown_key() {
    let w = world();
    let r = upload(&w.t, "r8k_not-a-real-key", &mixed("example.com")).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // a key that differs from the real one by one character is still unknown
    let mut near = w.key.clone();
    near.pop();
    near.push('x');
    assert_eq!(upload(&w.t, &near, &mixed("example.com")).await.status, StatusCode::UNAUTHORIZED);
    // the view token is not an upload key
    assert_eq!(upload(&w.t, &w.view, &mixed("example.com")).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(scan_count(&w.t), 0);
}

#[tokio::test]
async fn rejects_upload_with_empty_or_non_bearer_authorization() {
    let w = world();
    let body = serde_json::to_vec(&mixed("example.com")).unwrap();
    let basic = format!("Basic {}", w.key);
    for auth in ["Bearer ", "Bearer", "", &basic, w.key.as_str()] {
        let r = upload_with(&w.t, &[("content-type", "application/json"), ("authorization", auth)], body.clone()).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "authorization {auth:?}");
    }
    assert_eq!(scan_count(&w.t), 0);
}

#[tokio::test]
async fn legacy_workspace_upload_key_stores_the_scan() {
    let w = world();
    let rep = mixed("example.com");
    let r = upload(&w.t, &w.key, &rep).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json(), serde_json::json!({"ok": true, "dashboard": format!("/app/w/{}", w.view)}));
    let row: (i64, String, String, i64, i64, i64, i64, i64, i64, i64, i64) = w.t.db().lock().unwrap().query_row(
        "SELECT ws, target, mode, score, now, next, later, vendor, safe, locks, findings FROM scans", [],
        |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?, x.get(5)?, x.get(6)?, x.get(7)?, x.get(8)?, x.get(9)?, x.get(10)?))).unwrap();
    assert_eq!(row, (w.ws, "example.com".into(), "scan".into(), 49, 2, 0, 0, 1, 1, 4, 4));
}

#[tokio::test]
async fn device_flow_key_uploads_and_is_marked_used() {
    let w = world();
    let key = format!("r8k_{}", "d1".repeat(16));
    w.t.db().lock().unwrap().execute("INSERT INTO keys (key_hash, ws, label, created) VALUES (?1, ?2, 'ci runner', 1)", params![crate::auth::hash(&key), w.ws]).unwrap();
    let r = upload(&w.t, &key, &mixed("example.com")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["dashboard"], format!("/app/w/{}", w.view));
    let (ws, used): (i64, Option<i64>) = w.t.db().lock().unwrap().query_row("SELECT s.ws, k.last_used FROM scans s, keys k", [], |x| Ok((x.get(0)?, x.get(1)?))).unwrap();
    assert_eq!(ws, w.ws);
    assert!(used.is_some_and(|t| t > 1), "last_used should be stamped");
}

#[tokio::test]
async fn rejects_malformed_json_with_400() {
    let w = world();
    let auth = format!("Bearer {}", w.key);
    let r = upload_with(&w.t, &[("content-type", "application/json"), ("authorization", &auth)], b"{\"target\": \"example.com\",".to_vec()).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(scan_count(&w.t), 0);
}

#[tokio::test]
async fn rejects_json_that_is_not_a_report_with_422() {
    let w = world();
    let auth = format!("Bearer {}", w.key);
    for body in [r#"{"target": "example.com"}"#, "[]", r#"{"target":"x","when":"y","mode":"scan","endpoints":[],"locks":[],"findings":0,"score":-5,"counts":{"now":0,"next":0,"later":0,"vendor":0,"safe":0},"engines":[],"notes":[]}"#] {
        let r = upload_with(&w.t, &[("content-type", "application/json"), ("authorization", &auth)], body.as_bytes().to_vec()).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "body {body}");
    }
    assert_eq!(scan_count(&w.t), 0);
}

#[tokio::test]
async fn rejects_upload_without_json_content_type_with_415() {
    let w = world();
    let auth = format!("Bearer {}", w.key);
    let r = upload_with(&w.t, &[("authorization", &auth)], serde_json::to_vec(&mixed("example.com")).unwrap()).await;
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(scan_count(&w.t), 0);
}

#[tokio::test]
async fn upload_over_25_mib_is_413() {
    let w = world();
    let auth = format!("Bearer {}", w.key);
    let body = vec![b' '; 25 * 1024 * 1024 + 1];
    let r = upload_with(&w.t, &[("content-type", "application/json"), ("authorization", &auth)], body).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(scan_count(&w.t), 0);
}

#[tokio::test]
async fn upload_drops_code_snippets_but_keeps_other_details() {
    let w = world();
    let place = |kind: &str, path: &str| Place { kind: kind.into(), path: path.into(), how: "file scan".into() };
    let code = Finding { key: "code:app/sign.py:RSA".into(), title: "app/sign.py".into(), what: "RSA signature in code".into(), algorithm: "RSA-2048".into(),
        place: place("Code", "app/sign.py:12"), internet_facing: false, class: Class::CodeSignature, extra: Some("signature = signer.sign(digest)".into()) };
    let cfg = Finding { key: "cfg:deploy/nginx.conf".into(), title: "deploy/nginx.conf".into(), what: "TLS server config".into(), algorithm: "X25519".into(),
        place: place("Config", "deploy/nginx.conf:7"), internet_facing: true, class: Class::TlsConfig { pq: false, tls13: true, line: Some("ssl_ecdh_curve X25519;".into()) },
        extra: Some("ssl_ecdh_curve X25519;".into()) };
    let rep = crate::build_report("example.com", "scan", vec![], vec![code, cfg], vec![outside_run("example.com")], vec![], None);
    assert!(rep.locks.iter().all(|l| l.extra.is_some()), "fixture: both locks carry details before upload");
    w.upload(&rep).await;
    let json: String = w.t.db().lock().unwrap().query_row("SELECT json FROM scans", [], |r| r.get(0)).unwrap();
    let stored: Report = serde_json::from_str(&json).unwrap();
    let by_id = |id: &str| stored.locks.iter().find(|l| l.id == id).unwrap().extra.clone();
    assert_eq!(by_id("code:app/sign.py:RSA"), None);
    assert_eq!(by_id("cfg:deploy/nginx.conf").as_deref(), Some("ssl_ecdh_curve X25519;"));
    assert!(!json.contains("signer.sign"), "the code snippet must not be stored");
}

#[tokio::test]
async fn whoami_names_the_workspace_of_a_key() {
    let w = world();
    let auth = format!("Bearer {}", w.key);
    let r = w.t.send(Method::GET, "/api/workspace", &[("authorization", &auth)], vec![]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json(), serde_json::json!({"name": "Example team", "dashboard": format!("/app/w/{}", w.view)}));
}

#[tokio::test]
async fn whoami_rejects_unknown_or_missing_keys() {
    let w = world();
    assert_eq!(w.t.get("/api/workspace", None).await.status, StatusCode::UNAUTHORIZED);
    let r = w.t.send(Method::GET, "/api/workspace", &[("authorization", "Bearer r8k_nope")], vec![]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json()["error"], "unknown upload key");
}

// ------------------------------------------------------------------ auth_ws and ws_for (unit)

#[test]
fn auth_ws_accepts_only_a_bearer_with_a_known_key() {
    let w = world();
    let h = |v: Option<&str>| { let mut m = HeaderMap::new(); if let Some(v) = v { m.insert("authorization", HeaderValue::from_str(v).unwrap()); } m };
    assert_eq!(auth_ws(w.t.db(), &h(None)), None);
    assert_eq!(auth_ws(w.t.db(), &h(Some("Bearer "))), None);
    assert_eq!(auth_ws(w.t.db(), &h(Some("bearer x"))), None);
    assert_eq!(auth_ws(w.t.db(), &h(Some("Bearer r8k_unknown"))), None);
    assert_eq!(auth_ws(w.t.db(), &h(Some(&format!("Bearer {}", w.key)))), Some((w.ws, w.view.clone())));
    let device = format!("r8k_{}", "ab".repeat(16));
    w.t.db().lock().unwrap().execute("INSERT INTO keys (key_hash, ws, label, created) VALUES (?1, ?2, '', 1)", params![crate::auth::hash(&device), w.ws]).unwrap();
    assert_eq!(auth_ws(w.t.db(), &h(Some(&format!("Bearer {device}")))), Some((w.ws, w.view.clone())));
}

#[test]
fn ws_for_requires_membership() {
    let w = world();
    let (uid2, _, ws2, _, view2) = w.other("second@example.com");
    let user = |id: i64| crate::auth::User { id, email: String::new(), name: String::new() };
    assert_eq!(ws_for(w.t.db(), &w.view, &user(w.uid)).map(|x| (x.id, x.name)), Some((w.ws, "Example team".to_string())));
    assert!(ws_for(w.t.db(), &w.view, &user(uid2)).is_none());
    assert!(ws_for(w.t.db(), &view2, &user(w.uid)).is_none());
    assert_eq!(ws_for(w.t.db(), &view2, &user(uid2)).map(|x| x.id), Some(ws2));
    assert!(ws_for(w.t.db(), "", &user(w.uid)).is_none());
    assert!(ws_for(w.t.db(), "' OR 1=1 --", &user(w.uid)).is_none());
}

#[test]
fn scans_skips_rows_that_are_not_reports() {
    let w = world();
    let good = serde_json::to_string(&mixed("example.com")).unwrap();
    {
        let c = w.t.db().lock().unwrap();
        for json in [good.as_str(), "not json", "{}"] {
            c.execute("INSERT INTO scans (ws, at, target, mode, score, json) VALUES (?1, 'at', 't', 'scan', 1, ?2)", params![w.ws, json]).unwrap();
        }
    }
    let s = scans(w.t.db(), w.ws);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].4.target, "example.com");
    assert!(scans(w.t.db(), w.ws + 1).is_empty());
}

// ------------------------------------------------------------------ pages after an upload

#[tokio::test]
async fn uploaded_scan_fills_the_overview() {
    let w = world();
    let sid = w.upload(&mixed("example.com")).await;
    let r = w.get(&w.w("")).await;
    assert_eq!(r.status, StatusCode::OK);
    let b = &r.body;
    assert!(b.contains("<title>Example team · Rot8</title>"));
    assert!(b.contains(&format!("<a href=\"/app/w/{}/scan/{sid}\">", w.view)), "links the last scan");
    assert!(b.contains("· example.com</a>"));
    assert!(b.contains("<b>49</b><span>/ 100</span>"), "readiness ring shows the score");
    assert!(b.contains("<b>2 locks need rotating now.</b> 1 of them are config changes your team could make this week."));
    assert!(b.contains("<h2>4 locks</h2>"));
    assert!(b.contains("4 findings, merged"));
    for (col, name, n) in [("#d92d20", "Rotate now", 2), ("#f79009", "Next", 0), ("#a3abc2", "Later", 0), ("#cfd4e2", "Vendor", 1), ("#32a071", "Safe", 1)] {
        assert!(b.contains(&format!("<i style=\"background:{col}\"></i>{name}</span><b>{n}</b>")), "legend {name} = {n}");
    }
    // the rotate-now list: the two ranked locks, in rank order, linking their lock pages
    let rotate = between(b, "<h2>Rotate now</h2>", "<section");
    assert!(rotate.contains("See all 2 →"));
    let (a, l) = (rotate.find("www.example.com").unwrap(), rotate.find("legacy.example.com").unwrap());
    assert!(a < l);
    assert!(rotate.contains(&format!("/app/w/{}/lock/0\"", w.view)) && rotate.contains(&format!("/app/w/{}/lock/1\"", w.view)));
    assert!(!rotate.contains("pq.example.com") && !rotate.contains("cdn.example.com"));
    assert!(b.contains("1 of 4 locks already safe"));
    let sources = between(b, "<div style=\"display:flex;gap:22px;flex-wrap:wrap\">", "</div>");
    assert!(sources.contains("4 endpoints"));
    assert!(!sources.contains("repositories") && !sources.contains("images"), "no repositories or images were scanned");
}

#[tokio::test]
async fn locks_page_lists_every_lock_and_filters_by_priority() {
    let w = world();
    w.upload(&mixed("example.com")).await;
    let all = w.get(&w.w("/locks")).await;
    assert_eq!(all.status, StatusCode::OK);
    let rows = between(&all.body, "<tbody>", "</tbody>");
    assert_eq!(rows.matches("<tr>").count(), 4);
    let order: Vec<usize> = ["www.", "legacy.", "cdn.", "pq."].iter().map(|h| rows.find(&format!("{h}example.com")).unwrap()).collect();
    assert!(order.windows(2).all(|p| p[0] < p[1]), "rank order www, legacy, cdn, pq");
    assert!(rows.contains("Rotate now · #1") && rows.contains("Rotate now · #2"));
    assert!(all.body.contains(&format!("<a class=\"on\" href=\"/app/w/{}/locks\">All<span>4</span></a>", w.view)));

    let now = w.get(&w.w("/locks?p=now")).await;
    let rows = between(&now.body, "<tbody>", "</tbody>");
    assert_eq!(rows.matches("<tr>").count(), 2);
    assert!(rows.contains("www.example.com") && rows.contains("legacy.example.com"));
    assert!(now.body.contains(&format!("<a class=\"on\" href=\"/app/w/{}/locks?p=now\">Rotate now<span>2</span></a>", w.view)));

    for (p, host) in [("vendor", "cdn.example.com"), ("safe", "pq.example.com")] {
        let r = w.get(&w.w(&format!("/locks?p={p}"))).await;
        let rows = between(&r.body, "<tbody>", "</tbody>");
        assert_eq!(rows.matches("<tr>").count(), 1, "filter {p}");
        assert!(rows.contains(host));
    }
    for p in ["next", "later"] {
        let r = w.get(&w.w(&format!("/locks?p={p}"))).await;
        assert_eq!(between(&r.body, "<tbody>", "</tbody>").matches("<tr>").count(), 0, "filter {p}");
    }
    // an unknown filter shows everything
    let odd = w.get(&w.w("/locks?p=bogus")).await;
    assert_eq!(between(&odd.body, "<tbody>", "</tbody>").matches("<tr>").count(), 4);
}

#[tokio::test]
async fn lock_page_shows_the_rules_and_places_of_that_lock() {
    let w = world();
    w.upload(&mixed("example.com")).await;
    let r = w.get(&w.w("/lock/1")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("<h1>legacy.example.com</h1>"));
    assert!(r.body.contains("Move to TLS 1.3, then turn on hybrid key exchange"));
    for rule in ["R1", "M1", "R10"] { assert!(r.body.contains(&format!(">{rule}</span>")), "rule {rule} listed"); }
    assert!(r.body.contains("Seen in 1 place<"));
    assert!(r.body.contains("legacy.example.com:443"));
    assert!(r.body.contains("10 years (assumed, not answered)"));
    assert!(r.body.contains(&format!("<a href=\"/app/w/{}/locks\">Locks</a>", w.view)));
    let safe = w.get(&w.w("/lock/3")).await;
    assert!(safe.body.contains("<h1>pq.example.com</h1>") && safe.body.contains(">R9</span>"));
}

#[tokio::test]
async fn lock_index_out_of_range_is_404_not_a_panic() {
    let w = world();
    let sid = w.upload(&mixed("example.com")).await;
    for path in [w.w("/lock/4"), w.w("/lock/999999"), w.w(&format!("/scan/{sid}/lock/4")), w.w(&format!("/scan/{sid}/lock/{}", usize::MAX))] {
        let r = w.get(&path).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(r.body, "No such lock");
    }
}

#[tokio::test]
async fn malformed_numbers_in_paths_are_400() {
    let w = world();
    w.upload(&mixed("example.com")).await;
    for path in [w.w("/lock/-1"), w.w("/lock/abc"), w.w("/lock/18446744073709551616"), w.w("/scan/x"), w.w("/scan/1.5/report"), w.w("/scan/1/lock/one")] {
        assert_eq!(w.get(&path).await.status, StatusCode::BAD_REQUEST, "{path}");
    }
}

#[tokio::test]
async fn scans_page_lists_scans_newest_first() {
    let w = world();
    let mut ids = vec![];
    for d in ["first.example", "second.example", "third.example"] { ids.push(w.upload(&mixed(d)).await); }
    let r = w.get(&w.w("/scans")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("3 uploaded"));
    let pos: Vec<usize> = ids.iter().map(|id| r.body.find(&format!("/app/w/{}/scan/{id}\"", w.view)).unwrap()).collect();
    assert!(pos[2] < pos[1] && pos[1] < pos[0], "newest first");
    assert!(r.body.contains("<b class=\"sc\" style=\"color:#b42318\">49</b>"));
    assert!(r.body.contains("2 now · 0 next · 0 later · 1 vendor · 1 safe<small>4 findings → 4 locks</small>"));
    assert!(r.body.contains("4 endpoints"));
    assert!(r.body.contains("<em>3</em>"), "sidebar counts the scans");
}

#[tokio::test]
async fn scan_page_shows_that_scan_as_it_was() {
    let w = world();
    let old = w.upload(&report("old.example", vec![ep("www.old.example", "TLS 1.3", "X25519", false)])).await;
    w.upload(&mixed("new.example")).await;
    let r = w.get(&w.w(&format!("/scan/{old}"))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("<h1>old.example</h1>"));
    assert!(r.body.contains("1 lock to rotate now"));
    assert!(r.body.contains("1 locks from 1 findings."));
    assert!(r.body.contains(&format!("/app/w/{}/scan/{old}/lock/0\"", w.view)));
    assert!(r.body.contains(&format!("/app/w/{}/scan/{old}/cbom\"", w.view)));
    assert!(!r.body.contains("new.example</"), "only that scan's targets: {}", between(&r.body, "<tbody>", "</tbody>"));
    let lock = w.get(&w.w(&format!("/scan/{old}/lock/0"))).await;
    assert_eq!(lock.status, StatusCode::OK);
    assert!(lock.body.contains("<h1>www.old.example</h1>"));
    assert!(lock.body.contains(&format!("<a href=\"/app/w/{}/scan/{old}\">Scan</a>", w.view)));
    assert_eq!(w.get(&w.w("/scan/999999")).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn scan_report_is_the_full_html_report() {
    let w = world();
    let sid = w.upload(&mixed("example.com")).await;
    let r = w.get(&w.w(&format!("/scan/{sid}/report"))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers["content-type"].to_str().unwrap().starts_with("text/html"));
    assert!(r.body.starts_with("<!doctype html>"));
    assert!(r.body.contains("<h1>example.com</h1>"));
    assert!(r.body.contains("legacy.example.com"));
    assert_eq!(w.get(&w.w("/scan/424242/report")).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cbom_downloads_are_cyclonedx_json() {
    let w = world();
    let old = w.upload(&report("old.example", vec![ep("www.old.example", "TLS 1.3", "X25519", false)])).await;
    w.upload(&mixed("example.com")).await;
    for (path, target, n) in [(w.w("/cbom"), "example.com", 4), (w.w(&format!("/scan/{old}/cbom")), "old.example", 1)] {
        let r = w.get(&path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert_eq!(r.headers["content-type"], "application/json");
        assert_eq!(r.headers["content-disposition"], "attachment; filename=\"rot8-cbom.json\"");
        let v: serde_json::Value = serde_json::from_str(&r.body).expect("valid JSON");
        assert_eq!(v["bomFormat"], "CycloneDX");
        assert_eq!(v["specVersion"], "1.6");
        assert_eq!(v["metadata"]["component"]["name"], target);
        let comps = v["components"].as_array().unwrap();
        assert_eq!(comps.len(), n);
        assert!(comps.iter().all(|c| c["type"] == "cryptographic-asset"));
    }
    assert_eq!(w.get(&w.w("/scan/31337/cbom")).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cbom_of_an_empty_workspace_is_404() {
    let w = world();
    let r = w.get(&w.w("/cbom")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.body, "No scans yet");
}

#[tokio::test]
async fn rules_page_counts_the_locks_each_rule_fired_on() {
    let w = world();
    w.upload(&mixed("example.com")).await;
    let r = w.get(&w.w("/rules")).await;
    assert_eq!(r.status, StatusCode::OK);
    let fired = |rule: &str| -> String {
        let row = between(&r.body, &format!(">{rule}</span>"), "</tr>");
        row.rsplit("<b style=\"color:var(--ink)\">").next().unwrap().trim_end_matches("</b></td>").to_string()
    };
    for (rule, n) in [("R1", "2"), ("M1", "2"), ("R10", "1"), ("R8", "1"), ("R9", "1"), ("R4", "0"), ("S1", "0")] {
        assert_eq!(fired(rule), n, "rule {rule}");
    }
}

#[tokio::test]
async fn upload_page_redirects_to_get_started() {
    let w = world();
    let r = w.get(&w.w("/upload")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), w.w("/start"));
}

// ------------------------------------------------------------------ access control

fn pages(view: &str, sid: i64) -> Vec<String> {
    ["".to_string(), "/locks".into(), "/lock/0".into(), "/rules".into(), "/scans".into(), format!("/scan/{sid}"), format!("/scan/{sid}/report"),
     format!("/scan/{sid}/cbom"), format!("/scan/{sid}/lock/0"), "/cbom".into(), "/start".into(), "/agents".into(), "/status".into()]
        .iter().map(|p| format!("/app/w/{view}{p}")).collect()
}

#[tokio::test]
async fn workspace_pages_redirect_to_signin_without_a_session() {
    let w = world();
    let sid = w.upload(&mixed("example.com")).await;
    for p in pages(&w.view, sid) {
        let r = w.t.get(&p, None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{p}");
        assert_eq!(r.location(), format!("/signin?next={p}"), "{p}");
    }
    // the query string survives, encoded
    let r = w.t.get(&w.w("/locks?p=now"), None).await;
    assert_eq!(r.location(), format!("/signin?next=/app/w/{}/locks%3Fp%3Dnow", w.view));
}

#[tokio::test]
async fn forged_or_expired_sessions_redirect_to_signin() {
    let w = world();
    let forged = "rot8_session=0000000000000000000000000000000000000000000000000000000000000000";
    assert_eq!(w.t.get(&w.w(""), Some(forged)).await.status, StatusCode::SEE_OTHER);
    assert_eq!(w.get(&w.w("")).await.status, StatusCode::OK);
    w.t.db().lock().unwrap().execute("UPDATE sessions SET expires = 0", []).unwrap();
    let r = w.get(&w.w("")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location().starts_with("/signin?next="));
}

#[tokio::test]
async fn signed_in_non_member_gets_no_workspace_page() {
    let w = world();
    let sid = w.upload(&mixed("example.com")).await;
    let (_, stranger) = w.t.user("stranger@example.org");
    for p in pages(&w.view, sid) {
        let r = w.t.get(&p, Some(&stranger)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{p}");
        assert!(!r.body.contains("example.com"), "nothing of the workspace leaks on {p}");
    }
    // and the owner still sees them all (the list is not vacuous)
    for p in pages(&w.view, sid) { assert!(w.get(&p).await.status.is_success(), "{p}"); }
}

#[tokio::test]
async fn scan_ids_from_another_workspace_are_refused() {
    let w = world();
    let theirs = w.upload(&mixed("secret.example")).await;
    let (_, cookie_b, _, key_b, view_b) = w.other("b@example.org");
    upload(&w.t, &key_b, &mixed("mine.example")).await;
    for rest in [format!("/scan/{theirs}"), format!("/scan/{theirs}/report"), format!("/scan/{theirs}/cbom"), format!("/scan/{theirs}/lock/0")] {
        let r = w.t.get(&format!("/app/w/{view_b}{rest}"), Some(&cookie_b)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{rest}");
        assert!(!r.body.contains("secret.example"), "{rest}");
    }
}

// ------------------------------------------------------------------ escaping

/// A report whose every free-text field carries markup.
fn hostile(when: &str) -> Report {
    let mut r = report(&format!("{XSS_ATTR}example.com"), vec![ep(&format!("{XSS}.example.com"), "TLS 1.3", &format!("X25519{XSS_ATTR}"), false),
                                                              ep(&format!("{XSS_ATTR}.example.org"), "TLS 1.2", "ECDHE", false)]);
    r.when = when.into();
    r.mode = format!("scan{XSS}");
    r.notes.push(XSS.into());
    r.engines[0].detail = XSS.into();
    r.engines.push(EngineRun { name: format!("rot8 file scan{XSS}"), what: "Repository".into(), status: format!("failed: {XSS}"), target: format!("/src/{XSS_ATTR}"), ..Default::default() });
    let l = &mut r.locks[0];
    l.places.push(Place { kind: XSS.into(), path: XSS_ATTR.into(), how: XSS.into() });
    l.action = XSS.into();
    l.what = XSS_ATTR.into();
    l.fix = XSS.into();
    l.hits[0].detail = XSS_ATTR.into();
    l.extra = Some(XSS.into());
    r
}

#[tokio::test]
async fn hostile_scan_strings_are_escaped_on_every_page() {
    let w = world();
    w.upload(&hostile(&format!("1 {XSS_ATTR}, 09:00 UTC"))).await;
    let sid = w.upload(&hostile(&format!("2 {XSS_ATTR}, 09:00 UTC"))).await;
    for p in [w.w(""), w.w("/locks"), w.w("/lock/0"), w.w("/lock/1"), w.w("/rules"), w.w("/scans"), w.w(&format!("/scan/{sid}")),
              w.w(&format!("/scan/{sid}/report")), w.w(&format!("/scan/{sid}/lock/0"))] {
        let r = w.get(&p).await;
        assert_eq!(r.status, StatusCode::OK, "{p}");
        assert_escaped(&r.body, &p);
    }
    // the fields were really shown, escaped
    let o = w.get(&w.w("")).await.body;
    assert!(o.contains("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;example.com"), "target shown escaped");
    assert!(o.contains("&lt;script&gt;alert(&quot;rot8&quot;)&lt;/script&gt;.example.com"), "hostname shown escaped");
    assert!(o.contains("Readiness by scan"), "the trend (with hostile dates) is drawn");
    let s = w.get(&w.w(&format!("/scan/{sid}"))).await.body;
    assert!(s.contains("scan&lt;script&gt;"), "mode shown escaped");
}

#[tokio::test]
async fn hostile_workspace_name_is_escaped_on_every_page() {
    let w = world();
    let r = w.t.post_form("/app/new", &format!("name={}", form_enc(&format!("{XSS}{XSS_ATTR}"))), Some(&w.cookie), None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let view = r.location().trim_start_matches("/app/w/").trim_end_matches("/start").to_string();
    let key = agent_key(&w, &view).await;
    let empty = w.get(&format!("/app/w/{view}")).await;
    assert!(empty.body.contains("No scans yet"));
    assert_escaped(&empty.body, "empty overview");
    upload(&w.t, &key, &mixed("example.com")).await;
    let sid = last_scan(&w.t);
    for p in [String::new(), "/locks".into(), "/lock/0".into(), "/rules".into(), "/scans".into(), format!("/scan/{sid}"), format!("/scan/{sid}/lock/0"),
              "/start".into(), "/agents".into()] {
        let r = w.get(&format!("/app/w/{view}{p}")).await;
        assert_eq!(r.status, StatusCode::OK, "{p}");
        assert_escaped(&r.body, &p);
        assert!(r.body.contains("<b>&lt;script&gt;alert(&quot;rot8&quot;)&lt;/script&gt;&quot;&gt;&lt;img src=x onerror=alert(1)&gt;</b>"), "name in the sidebar on {p}");
        assert!(r.body.contains("<title>&lt;script&gt;"), "title on {p}");
    }
    // the workspace list on /app (two workspaces now)
    let home = w.get("/app").await;
    assert_eq!(home.status, StatusCode::OK);
    assert_escaped(&home.body, "/app");
}

#[tokio::test]
async fn workspace_initial_is_escaped_in_the_sidebar() {
    // regression: the sidebar's one-letter badge was written raw, so a name starting with '<' put a raw '<' in the page
    let w = world();
    w.t.db().lock().unwrap().execute("UPDATE workspaces SET name = '<b>old' WHERE id = ?1", params![w.ws]).unwrap();
    let r = w.get(&w.w("")).await;
    assert!(r.body.contains("<i>&lt;</i>"), "badge escaped");
    assert!(!r.body.contains("<i><</i>"));
    let ws = Ws { id: w.ws, name: "\"&".into(), view: w.view.clone() };
    assert!(shell(&ws, "Overview", 0, 0, "").0.contains("<i>&quot;</i>"));
}

#[tokio::test]
async fn place_kinds_are_escaped_in_the_rotate_now_list() {
    // regression: places_inline wrote each place kind into the overview unescaped
    let w = world();
    let mut r = mixed("example.com");
    r.locks[0].places.push(Place { kind: "<img src=x onerror=alert(2)>".into(), path: "x".into(), how: "x".into() });
    w.upload(&r).await;
    let o = w.get(&w.w("")).await;
    assert!(!o.body.contains("<img src=x onerror=alert(2)>"));
    assert!(o.body.contains("&lt;img src=x onerror=alert(2)&gt;"));
}

#[test]
fn places_inline_lists_each_kind_once_in_order_escaped() {
    let p = |k: &str, path: &str| Place { kind: k.into(), path: path.into(), how: String::new() };
    let html = places_inline(&[p("Outside", "a:443"), p("Config", "nginx.conf"), p("Outside", "b:443"), p("<x>", "y")]);
    assert_eq!(html.matches("<span style=").count(), 3);
    let (o, c, x) = (html.find("Outside</span>").unwrap(), html.find("Config</span>").unwrap(), html.find("&lt;x&gt;</span>").unwrap());
    assert!(o < c && c < x);
    assert!(!html.contains("<x>"));
    assert_eq!(places_inline(&[]), "");
}

// ------------------------------------------------------------------ /app/new

/// Creates an agent key on a workspace's Agents page and returns it (it is shown once).
async fn agent_key(w: &World, view: &str) -> String {
    let r = w.t.post_form(&format!("/app/w/{view}/agents/new"), "label=tests", Some(&w.cookie), None).await;
    assert_eq!(r.status, StatusCode::OK);
    let at = r.body.find("r8k_").expect("the new key is shown");
    r.body[at..at + 36].to_string()
}

async fn create_ws(w: &World, name: &str) -> Resp {
    w.t.post_form("/app/new", &format!("name={}", form_enc(name)), Some(&w.cookie), None).await
}

fn ws_by(w: &World, view: &str) -> (i64, String) {
    w.t.db().lock().unwrap().query_row("SELECT id, name FROM workspaces WHERE view = ?1", params![view], |x| Ok((x.get(0)?, x.get(1)?))).unwrap()
}

fn view_of(r: &Resp) -> String {
    let loc = r.location();
    assert!(loc.starts_with("/app/w/") && loc.ends_with("/start"), "redirect {loc}");
    loc.trim_start_matches("/app/w/").trim_end_matches("/start").to_string()
}

#[tokio::test]
async fn create_trims_the_name_and_makes_the_creator_owner() {
    let w = world();
    let r = create_ws(&w, "   Payments platform  ").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let view = view_of(&r);
    assert_eq!(view.len(), 32);
    assert!(view.chars().all(|c| c.is_ascii_hexdigit()));
    let (id, name) = ws_by(&w, &view);
    assert_eq!(name, "Payments platform");
    let (role, stored): (String, String) = w.t.db().lock().unwrap().query_row("SELECT m.role, w.upload_key FROM members m JOIN workspaces w ON w.id = m.ws WHERE m.ws = ?1 AND m.user_id = ?2",
        params![id, w.uid], |x| Ok((x.get(0)?, x.get(1)?))).unwrap();
    assert_eq!(role, "owner");
    assert!(crate::auth::is_hash(&stored) && !stored.starts_with("r8k_"), "only the upload key's hash is stored: {stored}");
    assert_eq!(upload(&w.t, &stored, &mixed("example.com")).await.status, StatusCode::UNAUTHORIZED, "the stored hash is not a key");
    // the new workspace works for its creator and an agent key uploads into it
    assert_eq!(w.get(&format!("/app/w/{view}")).await.status, StatusCode::OK);
    let key = agent_key(&w, &view).await;
    assert_eq!(upload(&w.t, &key, &mixed("example.com")).await.json()["dashboard"], format!("/app/w/{view}"));
}

#[tokio::test]
async fn create_drops_control_characters() {
    let w = world();
    let r = create_ws(&w, "Ops\u{7}\tteam\r\n\u{1b}[31m red\u{0}").await;
    assert_eq!(ws_by(&w, &view_of(&r)).1, "Opsteam[31m red");
}

#[tokio::test]
async fn create_caps_the_name_at_60_characters() {
    let w = world();
    let r = create_ws(&w, &"a".repeat(100)).await;
    assert_eq!(ws_by(&w, &view_of(&r)).1, "a".repeat(60));
    // characters, not bytes
    let r = create_ws(&w, &"é".repeat(70)).await;
    let name = ws_by(&w, &view_of(&r)).1;
    assert_eq!(name.chars().count(), 60);
    assert_eq!(name, "é".repeat(60));
    let exact = "b".repeat(60);
    assert_eq!(ws_by(&w, &view_of(&create_ws(&w, &exact).await)).1, exact);
}

#[tokio::test]
async fn create_with_a_blank_name_redirects_back_without_creating() {
    let w = world();
    for name in ["", "     ", "\u{1}\u{2}\u{7f}", "\t\n"] {
        let r = create_ws(&w, name).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{name:?}");
        assert_eq!(r.location(), "/app", "{name:?}");
    }
    let n: i64 = w.t.db().lock().unwrap().query_row("SELECT count(*) FROM workspaces", [], |x| x.get(0)).unwrap();
    assert_eq!(n, 1, "only the fixture workspace");
}

#[tokio::test]
async fn create_requires_a_session_and_a_name_field() {
    let w = world();
    let r = w.t.post_form("/app/new", "name=Mine", None, None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/signin?next=/app/new");
    assert_eq!(w.t.post_form("/app/new", "title=Mine", Some(&w.cookie), None).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    let n: i64 = w.t.db().lock().unwrap().query_row("SELECT count(*) FROM workspaces", [], |x| x.get(0)).unwrap();
    assert_eq!(n, 1);
}

// ------------------------------------------------------------------ trend and counts

fn dated(mut r: Report, when: &str) -> Report { r.when = when.into(); r }

fn trend_svg(body: &str) -> &str { between(body, "aria-label=\"Readiness by scan\"", "</svg>") }

#[tokio::test]
async fn trend_compares_only_scans_of_the_same_scope() {
    let w = world();
    let one = || ep("www.example.com", "TLS 1.3", "X25519", false);
    w.upload(&dated(report("example.com", vec![one()]), "1 December 2026, 09:00 UTC")).await; // 30
    w.upload(&dated(report("example.org", vec![ep("pq.example.org", "TLS 1.3", "X25519MLKEM768", true)]), "2 December 2026, 09:00 UTC")).await; // 100, other scope
    w.upload(&dated(report("example.com", vec![one(), ep("pq.example.com", "TLS 1.3", "X25519MLKEM768", true)]), "3 December 2026, 09:00 UTC")).await; // 65
    let b = w.get(&w.w("")).await.body;
    assert!(b.contains("<b>65</b><span>/ 100</span>"));
    assert!(b.contains("<span class=\"pill safe\">"), "an improvement is green");
    assert!(b.contains("+35 since the first scan of this scope"));
    let svg = trend_svg(&b);
    assert_eq!(svg.matches("<circle").count(), 2, "only the two example.com scans");
    let (a, c) = (svg.find(">30</text>").unwrap(), svg.find(">65</text>").unwrap());
    assert!(a < c, "oldest first");
    assert!(svg.contains(">1 Dec</text>") && svg.contains(">3 Dec</text>"));
    assert!(!svg.contains(">100</text>") && !svg.contains("2 Dec"));
}

#[tokio::test]
async fn a_lower_score_shows_a_warning_delta() {
    let w = world();
    w.upload(&dated(report("example.com", vec![ep("pq.example.com", "TLS 1.3", "X25519MLKEM768", true)]), "1 December 2026, 09:00 UTC")).await;
    w.upload(&dated(report("example.com", vec![ep("www.example.com", "TLS 1.3", "X25519", false)]), "2 December 2026, 09:00 UTC")).await;
    let b = w.get(&w.w("")).await.body;
    assert!(b.contains("<span class=\"pill now\">"));
    assert!(b.contains("-70 since the first scan of this scope"));
    assert!(!b.contains("+-70"));
}

#[tokio::test]
async fn trend_shows_the_last_six_and_delta_counts_from_the_first() {
    let w = world();
    for (i, s) in [10u32, 20, 30, 40, 50, 60, 70].iter().enumerate() {
        let mut r = dated(report("example.com", vec![]), &format!("{} November 2026, 09:00 UTC", i + 1));
        r.score = *s;
        w.upload(&r).await;
    }
    let b = w.get(&w.w("")).await.body;
    let svg = trend_svg(&b);
    assert_eq!(svg.matches("<circle").count(), 6);
    assert!(!svg.contains(">10</text>") && svg.contains(">20</text>") && svg.contains(">70</text>"));
    assert!(b.contains("+60 since the first scan of this scope"));
}

#[tokio::test]
async fn same_day_scans_are_labelled_by_time() {
    let w = world();
    w.upload(&dated(report("example.com", vec![]), "4 December 2026, 09:00 UTC")).await;
    w.upload(&dated(report("example.com", vec![]), "4 December 2026, 10:30 UTC")).await;
    let b = w.get(&w.w("")).await.body;
    let svg = trend_svg(&b);
    assert!(svg.contains(">09:00</text>") && svg.contains(">10:30</text>"));
    assert!(!svg.contains("4 Dec"));
    assert!(!b.contains("since the first scan"), "no change, no delta pill");
}

#[tokio::test]
async fn a_single_scan_shows_the_trend_placeholder() {
    let w = world();
    w.upload(&mixed("example.com")).await;
    let b = w.get(&w.w("")).await.body;
    assert!(b.contains("The trend appears after a second scan"));
    assert!(!b.contains("Readiness by scan"));
    assert!(!b.contains("since the first scan"));
}

#[tokio::test]
async fn empty_workspace_shows_the_empty_state() {
    let w = world();
    for p in ["", "/locks"] {
        let r = w.get(&w.w(p)).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.body.contains("<h1>Example team</h1><p class=\"leadx\">No scans yet."), "{p}");
        assert!(r.body.contains(&format!("href=\"/app/w/{}/upload\">How to upload a scan</a>", w.view)));
    }
    let s = w.get(&w.w("/scans")).await;
    assert!(s.body.contains("0 uploaded"));
    let rules = w.get(&w.w("/rules")).await;
    assert_eq!(rules.status, StatusCode::OK);
    assert!(!rules.body.contains("<b style=\"color:var(--ink)\">1</b>"));
    assert_eq!(w.get(&w.w("/lock/0")).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_scan_with_no_locks_shows_100_and_zero_locks() {
    // regression: the lock total was clamped to 1, so an empty scan read "1 locks" and "0 of 1 locks already safe"
    let w = world();
    let r = report("example.com", vec![]);
    assert_eq!((r.score, r.locks.len()), (100, 0));
    w.upload(&r).await;
    let b = w.get(&w.w("")).await.body;
    assert!(b.contains("<b>100</b><span>/ 100</span>"));
    assert!(b.contains("<b>Nothing needs rotating now.</b>"));
    assert!(b.contains("<h2>0 locks</h2>"));
    assert!(b.contains("0 of 0 locks already safe"));
    assert!(b.contains("Every lock found is already post-quantum."));
    assert!(!b.contains("<h2>1 locks</h2>"));
}

#[tokio::test]
async fn nothing_to_rotate_now_points_at_the_next_lock() {
    let w = world();
    let mut cdn = ep("cdn.example.com", "TLS 1.3", "X25519", false);
    cdn.provider = Some("ExampleCDN".into());
    cdn.managed = true;
    w.upload(&report("example.com", vec![cdn])).await;
    let b = w.get(&w.w("")).await.body;
    assert!(b.contains("<h2>Nothing to rotate now</h2>"));
    assert!(b.contains("Next on the list: <b style=\"color:var(--ink)\">cdn.example.com</b> (Vendor): Ask ExampleCDN when it will offer hybrid post-quantum key exchange"));
}

// ------------------------------------------------------------------ live runs, seen from the dashboard

async fn new_run(t: &TestApp, key: &str, target: &str) -> String {
    let r = t.post_json("/api/runs", &serde_json::json!({"target": target, "mode": "scan"}), Some(key)).await;
    assert_eq!(r.status, StatusCode::OK);
    r.json()["run"].as_str().unwrap().to_string()
}

async fn upload_for_run(t: &TestApp, key: &str, run: &str, r: &Report) -> Resp {
    let auth = format!("Bearer {key}");
    t.send(Method::POST, "/api/upload", &[("content-type", "application/json"), ("authorization", &auth), ("x-rot8-run", run)], serde_json::to_vec(r).unwrap()).await
}

#[tokio::test]
async fn upload_with_a_run_header_finishes_that_run() {
    let w = world();
    let run = new_run(&w.t, &w.key, "example.com").await;
    assert_eq!(crate::live::running(&w.t.state.live, w.ws).map(|x| x.0), Some(run.clone()));
    assert_eq!(upload_for_run(&w.t, &w.key, &run, &mixed("example.com")).await.status, StatusCode::OK);
    assert_eq!(crate::live::running(&w.t.state.live, w.ws), None);
    let l = w.t.state.live.lock().unwrap();
    let r = &l[&run];
    assert!(r.done);
    assert_eq!(r.events.len(), 1);
    let ev: serde_json::Value = serde_json::from_str(&r.events[0]).unwrap();
    assert_eq!(ev["t"], "done");
    assert_eq!((ev["score"].as_u64(), ev["locks"].as_u64(), ev["findings"].as_u64()), (Some(49), Some(4), Some(4)));
    assert_eq!(ev["counts"], serde_json::json!({"now": 2, "next": 0, "later": 0, "vendor": 1, "safe": 1}));
    assert_eq!(ev["dashboard"], format!("/app/w/{}", w.view));
    assert!(ev["ring"].as_str().unwrap().contains("<b>49</b>"));
    assert!(ev["at"].is_string());
    let top: Vec<(u64, String, String, String)> = ev["top"].as_array().unwrap().iter()
        .map(|t| (t["i"].as_u64().unwrap(), t["title"].as_str().unwrap().into(), t["prio"].as_str().unwrap().into(), t["cls"].as_str().unwrap().into())).collect();
    assert_eq!(top, vec![(0, "www.example.com".into(), "Rotate now".into(), "now".into()), (1, "legacy.example.com".into(), "Rotate now".into(), "now".into()),
                         (2, "cdn.example.com".into(), "Vendor".into(), "later".into())], "non-safe locks only");
}

#[tokio::test]
async fn done_event_lists_at_most_four_top_locks() {
    let w = world();
    let run = new_run(&w.t, &w.key, "example.com").await;
    let eps = (0..6).map(|i| ep(&format!("h{i}.example.com"), "TLS 1.3", "X25519", false)).collect();
    upload_for_run(&w.t, &w.key, &run, &report("example.com", eps)).await;
    let ev: serde_json::Value = serde_json::from_str(&w.t.state.live.lock().unwrap()[&run].events[0]).unwrap();
    assert_eq!(ev["top"].as_array().unwrap().len(), 4);
    assert_eq!(ev["locks"], 6);
}

#[tokio::test]
async fn upload_cannot_finish_another_workspaces_run() {
    // regression: any upload key could finish any run (and write a done event into its live view) by naming it in x-rot8-run
    let w = world();
    let (_, _, ws_b, key_b, _) = w.other("b@example.org");
    let run_b = new_run(&w.t, &key_b, "b.example.org").await;
    let r = upload_for_run(&w.t, &w.key, &run_b, &mixed("example.com")).await;
    assert_eq!(r.status, StatusCode::OK, "the scan itself is still stored in the uploader's workspace");
    let l = w.t.state.live.lock().unwrap();
    assert!(!l[&run_b].done);
    assert!(l[&run_b].events.is_empty());
    drop(l);
    assert_eq!(crate::live::running(&w.t.state.live, ws_b).map(|x| x.0), Some(run_b));
    assert_eq!(scan_count(&w.t), 1);
}

#[tokio::test]
async fn running_scans_show_a_banner_until_they_finish() {
    let w = world();
    let run = new_run(&w.t, &w.key, "<b>example.com</b>").await;
    let o = w.get(&w.w("")).await.body;
    assert!(o.contains(&format!("<a href=\"/app/w/{}/live/{run}\"", w.view)));
    assert!(o.contains("A scan of &lt;b&gt;example.com&lt;/b&gt; is running now. Watch it live →"));
    assert!(o.contains("The first scan is running."));
    let s = w.get(&w.w("/scans")).await.body;
    assert!(s.contains("● Live") && s.contains(&format!("/app/w/{}/live/{run}\"", w.view)));
    upload_for_run(&w.t, &w.key, &run, &mixed("example.com")).await;
    let o = w.get(&w.w("")).await.body;
    assert!(!o.contains("is running now"));
    assert!(o.contains("<h1>Overview</h1>"));
    assert!(!w.get(&w.w("/scans")).await.body.contains("● Live"));
}

// ------------------------------------------------------------------ pure helpers

#[test]
fn short_date_keeps_day_and_three_letter_month() {
    assert_eq!(short_date("4 December 2026, 10:30 UTC"), "4 Dec");
    assert_eq!(short_date("12 May 2026, 00:00 UTC"), "12 May");
    assert_eq!(short_date(""), "");
    assert_eq!(short_date("Tuesday"), "Tuesday");
    assert_eq!(short_date(", 10:30"), ", 10:30");
}

#[test]
fn short_date_cuts_months_by_character_not_byte() {
    // regression: `&m[..3]` sliced bytes, so an uploaded date like "1 éé" panicked the overview
    assert_eq!(short_date("1 éé, 09:00"), "1 éé");
    assert_eq!(short_date("2 Décembre 2026, 09:00 UTC"), "2 Déc");
    assert_eq!(short_date("3 日本語の月"), "3 日本語");
}

#[test]
fn trend_needs_two_scans_and_draws_one_point_each() {
    let placeholder = "The trend appears after a second scan";
    assert!(trend(&[]).contains(placeholder));
    assert!(trend(&[("1 Dec".into(), 50)]).contains(placeholder));
    let svg = trend(&[("a".into(), 0), ("b".into(), 100)]);
    assert!(svg.contains("d=\"M34.0 82.0 L266.0 26.0\""), "0 at the bottom, 100 at the top: {svg}");
    let svg = trend(&[("a".into(), 10), ("b".into(), 20), ("c".into(), 30)]);
    assert_eq!(svg.matches("<circle").count(), 3);
    assert_eq!(svg.matches(" L").count(), 2);
    assert!(svg.contains("cx=\"150.0\""), "middle point centred");
}

#[test]
fn count_reads_each_priority() {
    let c = Counts { now: 1, next: 2, later: 3, vendor: 4, safe: 5 };
    assert_eq!([Prio::Now, Prio::Next, Prio::Later, Prio::Vendor, Prio::Safe].map(|p| count(&c, p)), [1, 2, 3, 4, 5]);
    assert_eq!(FILL.map(|f| f.0), [Prio::Now, Prio::Next, Prio::Later, Prio::Vendor, Prio::Safe]);
}

proptest! {
    #[test]
    fn short_date_never_panics(s in any::<String>()) {
        let _ = short_date(&s);
    }

    #[test]
    fn trend_never_writes_label_markup_raw(labels in proptest::collection::vec(any::<String>(), 2..7), scores in proptest::collection::vec(0u32..=100, 7)) {
        let pts: Vec<(String, u32)> = labels.iter().zip(&scores).map(|(l, s)| (format!("<zz{l}"), *s)).collect();
        let svg = trend(&pts);
        prop_assert!(!svg.contains("<zz"));
        prop_assert_eq!(svg.matches("<circle").count(), pts.len());
    }

    #[test]
    fn places_inline_never_writes_kind_markup_raw(kinds in proptest::collection::vec(any::<String>(), 0..6)) {
        let places: Vec<Place> = kinds.iter().map(|k| Place { kind: format!("<zz{k}"), path: String::new(), how: String::new() }).collect();
        prop_assert!(!places_inline(&places).contains("<zz"));
    }
}
