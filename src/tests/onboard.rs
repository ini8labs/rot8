//! Tests for `onboard` (a child module of it, so private items are reachable via `super::`).
//! First run, the Get started page, agent keys and the install files, through the in-memory app.
//! Tests never set ROT8_BASE_URL, so the app runs on its local default, http://localhost:8088.
#![allow(unused_imports)]
use super::*;
use crate::testkit::{Resp, TestApp};
use axum::http::{Method, StatusCode};

const BASE: &str = "http://localhost:8088";

// ------------------------------------------------------------------ helpers

fn count(t: &TestApp, sql: &str) -> i64 {
    t.db().lock().unwrap().query_row(sql, [], |r| r.get(0)).unwrap()
}

fn form_enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn report() -> serde_json::Value {
    serde_json::json!({"target": "example.com", "when": "1 December 2026, 10:00 UTC", "mode": "quick", "endpoints": [], "locks": [],
        "findings": 0, "score": 100, "counts": {"now": 0, "next": 0, "later": 0, "vendor": 0, "safe": 0}, "engines": [], "notes": []})
}

/// True when `needle` appears in any text value of any table.
fn db_contains(t: &TestApp, needle: &str) -> bool {
    let c = t.db().lock().unwrap();
    let tables: Vec<String> = c.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").unwrap()
        .query_map([], |r| r.get(0)).unwrap().map(|x| x.unwrap()).collect();
    tables.iter().any(|tb| {
        let mut st = c.prepare(&format!("SELECT * FROM \"{tb}\"")).unwrap();
        let n = st.column_count();
        let mut rows = st.query([]).unwrap();
        let mut found = false;
        while let Some(r) = rows.next().unwrap() {
            found |= (0..n).any(|i| matches!(r.get::<_, rusqlite::types::Value>(i), Ok(rusqlite::types::Value::Text(s)) if s.contains(needle)));
        }
        found
    })
}

/// The one-time agent key shown on the page ("r8k_" and 32 hex digits).
fn shown_key(body: &str) -> Option<String> {
    body.match_indices("r8k_").map(|(i, _)| &body[i..])
        .find(|s| s.as_bytes().get(4..36).is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)))
        .map(|s| s[..36].to_string())
}

async fn new_key(t: &TestApp, cookie: &str, view: &str, label: &str, origin: Option<&str>) -> Resp {
    t.post_form(&format!("/app/w/{view}/agents/new"), &format!("label={}", form_enc(label)), Some(cookie), origin).await
}

async fn revoke(t: &TestApp, cookie: &str, view: &str, key: &str, origin: Option<&str>) -> Resp {
    t.post_form(&format!("/app/w/{view}/agents/revoke"), &format!("id={}", &hash(key)[..12]), Some(cookie), origin).await
}

async fn upload_status(t: &TestApp, key: &str) -> StatusCode {
    t.post_json("/api/upload", &report(), Some(key)).await.status
}

// ------------------------------------------------------------------ pure helpers

#[test]
fn ago_counts_minutes_then_hours_then_days() {
    for (secs, text) in [(-30, "just now"), (0, "just now"), (119, "just now"), (120, "2 min ago"), (7199, "119 min ago"), (7200, "2 h ago"),
                         (172_799, "47 h ago"), (172_800, "2 days ago"), (30 * 86400 + 5, "30 days ago")] {
        assert_eq!(ago(secs), text, "{secs} s");
    }
}

#[test]
fn cmd_escapes_the_command_in_the_text_and_the_copy_attribute() {
    let html = cmd(r#"echo "<x>" & y"#);
    assert!(html.starts_with(r#"<div class="cmd2" data-c="echo &quot;&lt;x&gt;&quot; &amp; y">echo &quot;&lt;x&gt;&quot; &amp; y<button"#), "{html}");
    assert!(!html.contains("<x>"));
    assert_eq!(html.matches("<div class=\"cmd2\"").count(), 1);
}

#[test]
fn install_templates_carry_the_placeholder_the_server_fills_in() {
    assert_eq!(INSTALL_SH.matches("__ROT8_URL__").count(), 1);
    assert_eq!(K8S_YAML.matches("__ROT8_URL__").count(), 2);
}

// ------------------------------------------------------------------ /app

#[tokio::test]
async fn home_creates_one_workspace_named_after_the_email_domain() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let r = t.get("/app", Some(&c)).await;
    let wss = workspaces_of(t.db(), uid);
    assert_eq!(wss.len(), 1);
    assert_eq!(wss[0].1, "example.org");
    assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, format!("/app/w/{}/start", wss[0].2)));
    assert_eq!(t.get("/app", Some(&c)).await.location(), r.location(), "coming back goes to the same workspace");
    assert_eq!(count(&t, "SELECT count(*) FROM workspaces"), 1);
    assert_eq!(count(&t, &format!("SELECT count(*) FROM members WHERE user_id = {uid} AND role = 'owner'")), 1);
}

#[tokio::test]
async fn home_names_a_new_workspace_after_the_first_name() {
    let t = TestApp::new();
    let uid = crate::auth::upsert_user(t.db(), "ada@example.org", "Ada Lovelace", None);
    let c = crate::auth::session_cookie(uid, t.db()).split(';').next().unwrap().to_string();
    t.get("/app", Some(&c)).await;
    assert_eq!(workspaces_of(t.db(), uid)[0].1, "Ada's workspace");
}

#[tokio::test]
async fn home_sends_a_workspace_with_scans_to_its_overview() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let (_, key, view) = t.workspace(uid, "Lab");
    assert_eq!(t.get("/app", Some(&c)).await.location(), format!("/app/w/{view}/start"));
    assert_eq!(upload_status(&t, &key).await, StatusCode::OK);
    assert_eq!(t.get("/app", Some(&c)).await.location(), format!("/app/w/{view}"));
}

#[tokio::test]
async fn home_lists_every_workspace_when_there_are_several() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let (_, _, v1) = t.workspace(uid, "Lab <one> & co");
    let (_, _, v2) = t.workspace(uid, "Lab two");
    let r = t.get("/app", Some(&c)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("<h1 style=\"margin-top:30px\">Your workspaces</h1>"));
    assert!(r.body.contains(&format!(r#"href="/app/w/{v1}""#)) && r.body.contains(&format!(r#"href="/app/w/{v2}""#)));
    assert!(r.body.contains("<b>Lab &lt;one&gt; &amp; co</b>") && !r.body.contains("Lab <one>"));
    assert_eq!(count(&t, "SELECT count(*) FROM workspaces"), 2, "nothing new is created");
}

// ------------------------------------------------------------------ Get started and status

#[tokio::test]
async fn start_page_fills_in_this_dashboard_address_everywhere() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let (_, _, view) = t.workspace(uid, "Lab <b>");
    let r = t.get(&format!("/app/w/{view}/start"), Some(&c)).await;
    assert_eq!(r.status, StatusCode::OK);
    for s in [format!("curl -fsSL {BASE}/install.sh | sh"), format!("rot8 login --url {BASE}"), format!("kubectl apply -f {BASE}/kubernetes.yaml"),
              format!("-e ROT8_URL={BASE} -e ROT8_KEY=r8k_your_agent_key"), format!("ROT8_URL: {BASE}"),
              format!(r#"action="/app/w/{view}/agents/new""#), format!("fetch('/app/w/{view}/status')"), format!(r#"href="/app/w/{view}/agents""#),
              format!("{RELEASES}/rot8-aarch64-apple-darwin.tar.gz")] {
        assert!(r.body.contains(&s), "missing {s}");
    }
    assert!(r.body.contains("only the inventory reaches Lab &lt;b&gt;.") && !r.body.contains("Lab <b>"));
    assert!(!r.body.contains("__ROT8_URL__"));
}

#[tokio::test]
async fn status_reports_scans_and_a_running_scan() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let (_, key, view) = t.workspace(uid, "Lab");
    let url = format!("/app/w/{view}/status");
    let status = || t.get(&url, Some(&c));
    let r = status().await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json(), serde_json::json!({"scans": 0, "live": null}));
    upload_status(&t, &key).await;
    upload_status(&t, &key).await;
    assert_eq!(status().await.json(), serde_json::json!({"scans": 2, "live": null}));
    let run = t.post_json("/api/runs", &serde_json::json!({"target": "example.com", "mode": "quick"}), Some(&key)).await.json();
    let id = run["run"].as_str().unwrap();
    assert_eq!(status().await.json(), serde_json::json!({"scans": 2, "live": format!("/app/w/{view}/live/{id}")}));
}

// ------------------------------------------------------------------ agent keys

#[tokio::test]
async fn new_agent_key_is_shown_once_and_stored_only_as_a_hash() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let (ws, _, view) = t.workspace(uid, "Lab");
    let r = new_key(&t, &c, &view, "  prod-cluster\u{7} ", Some(BASE)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("<b>Agent key for prod-cluster</b>, shown once."));
    let key = shown_key(&r.body).expect("the new key is on the page");
    let label: String = t.db().lock().unwrap().query_row("SELECT label FROM keys WHERE key_hash = ?1 AND ws = ?2", params![hash(&key), ws], |r| r.get(0)).unwrap();
    assert_eq!(label, "prod-cluster");
    assert!(!db_contains(&t, &key) && !db_contains(&t, &key[4..]), "the raw key is never stored");

    let later = t.get(&format!("/app/w/{view}/agents"), Some(&c)).await;
    assert_eq!(later.status, StatusCode::OK);
    assert!(shown_key(&later.body).is_none(), "the key is not shown again");
    assert!(later.body.contains("<b>prod-cluster</b><span>created just now</span></td><td>never used</td>"));
    assert!(later.body.contains(&format!(r#"name="id" value="{}""#, &hash(&key)[..12])));
}

#[tokio::test]
async fn new_agent_key_label_is_cleaned_capped_and_defaults_to_agent() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let (_, _, view) = t.workspace(uid, "Lab");
    let long = "y".repeat(100);
    for (label, stored) in [("", "agent".to_string()), ("   ", "agent".to_string()), (long.as_str(), "y".repeat(60)), ("a\u{0}b\nc\td", "abcd".to_string())] {
        let key = shown_key(&new_key(&t, &c, &view, label, None).await.body).unwrap();
        let got: String = t.db().lock().unwrap().query_row("SELECT label FROM keys WHERE key_hash = ?1", params![hash(&key)], |r| r.get(0)).unwrap();
        assert_eq!(got, stored, "label {label:?}");
    }
}

#[tokio::test]
async fn agent_key_label_is_escaped_on_the_agents_page() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let (_, _, view) = t.workspace(uid, "Lab");
    let r = new_key(&t, &c, &view, "<script>alert(1)</script>", None).await;
    assert!(r.body.contains("&lt;script&gt;alert(1)&lt;/script&gt;") && !r.body.contains("<script>alert(1)"));
    let r = t.get(&format!("/app/w/{view}/agents"), Some(&c)).await;
    assert!(r.body.contains("<b>&lt;script&gt;alert(1)&lt;/script&gt;</b>") && !r.body.contains("<script>alert(1)"));
}

#[tokio::test]
async fn agent_key_authorizes_uploads_until_it_is_revoked() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let (ws, _, view) = t.workspace(uid, "Lab");
    let key = shown_key(&new_key(&t, &c, &view, "ci", None).await.body).unwrap();
    let keep = shown_key(&new_key(&t, &c, &view, "prod", None).await.body).unwrap();
    assert_eq!(upload_status(&t, &key).await, StatusCode::OK);
    assert_eq!(count(&t, &format!("SELECT count(*) FROM scans WHERE ws = {ws}")), 1);
    let r = revoke(&t, &c, &view, &key, Some(BASE)).await;
    assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, format!("/app/w/{view}/agents")));
    assert_eq!(upload_status(&t, &key).await, StatusCode::UNAUTHORIZED);
    assert_eq!(upload_status(&t, &keep).await, StatusCode::OK, "only the revoked key stops working");
}

#[tokio::test]
async fn revoking_from_another_workspace_leaves_the_key_alone() {
    let t = TestApp::new();
    let (a, a_cookie) = t.user("ada@example.org");
    let (_, _, a_view) = t.workspace(a, "Ada's lab");
    let key = shown_key(&new_key(&t, &a_cookie, &a_view, "ci", None).await.body).unwrap();
    let (b, b_cookie) = t.user("mallory@example.com");
    let (_, _, b_view) = t.workspace(b, "Mallory's lab");
    let r = revoke(&t, &b_cookie, &b_view, &key, None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "B may post to B's own workspace");
    assert_eq!(upload_status(&t, &key).await, StatusCode::OK, "but A's key is untouched");
}

#[tokio::test]
async fn agent_key_forms_posted_from_another_site_are_refused() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let (_, _, view) = t.workspace(uid, "Lab");
    for o in ["https://evil.example", "http://localhost.evil.example", "null"] {
        assert_eq!(new_key(&t, &c, &view, "x", Some(o)).await.status, StatusCode::FORBIDDEN, "Origin {o}");
    }
    assert_eq!(count(&t, "SELECT count(*) FROM keys"), 0);
    let key = shown_key(&new_key(&t, &c, &view, "ci", None).await.body).unwrap();
    for o in ["https://evil.example", "http://localhost.evil.example"] {
        assert_eq!(revoke(&t, &c, &view, &key, Some(o)).await.status, StatusCode::FORBIDDEN, "Origin {o}");
    }
    assert_eq!(upload_status(&t, &key).await, StatusCode::OK, "the key survives a cross-site revoke");
}

#[tokio::test]
async fn agent_key_forms_from_our_own_pages_are_accepted() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.org");
    let (_, _, view) = t.workspace(uid, "Lab");
    for o in [Some(BASE), Some("http://127.0.0.1:8088"), None] {
        assert_eq!(new_key(&t, &c, &view, "k", o).await.status, StatusCode::OK, "Origin {o:?}");
    }
    assert_eq!(count(&t, "SELECT count(*) FROM keys"), 3);
}

// ------------------------------------------------------------------ workspace isolation

#[tokio::test]
async fn other_users_get_nothing_from_a_workspace_they_do_not_belong_to() {
    let t = TestApp::new();
    let (a, a_cookie) = t.user("ada@example.org");
    let (_, _, view) = t.workspace(a, "Ada's secret lab");
    let key = shown_key(&new_key(&t, &a_cookie, &view, "a-key", None).await.body).unwrap();
    let (b, b_cookie) = t.user("mallory@example.com");
    t.workspace(b, "Mallory's lab");

    for page in ["start", "status", "agents"] {
        let r = t.get(&format!("/app/w/{view}/{page}"), Some(&b_cookie)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{page}");
        assert!(!r.body.contains("Ada's secret lab") && !r.body.contains("a-key"), "{page} leaks nothing");
    }
    let r = new_key(&t, &b_cookie, &view, "intruder", None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(shown_key(&r.body).is_none());
    assert_eq!(revoke(&t, &b_cookie, &view, &key, None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(count(&t, "SELECT count(*) FROM keys"), 1, "no key added, none removed");
    assert_eq!(upload_status(&t, &key).await, StatusCode::OK);
}

#[tokio::test]
async fn signed_out_visitors_are_sent_to_sign_in() {
    let t = TestApp::new();
    let (uid, _) = t.user("ada@example.org");
    let (_, _, view) = t.workspace(uid, "Lab");
    for page in ["start", "status", "agents"] {
        let r = t.get(&format!("/app/w/{view}/{page}"), None).await;
        assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, format!("/signin?next=/app/w/{view}/{page}")));
    }
    let r = t.post_form(&format!("/app/w/{view}/agents/new"), "label=x", None, None).await;
    assert_eq!(r.location(), format!("/signin?next=/app/w/{view}/agents/new"));
    assert_eq!(count(&t, "SELECT count(*) FROM keys"), 0);
}

#[tokio::test]
async fn unknown_workspace_is_not_found() {
    let t = TestApp::new();
    let (_, c) = t.user("ada@example.org");
    let r = t.get("/app/w/0123456789abcdef0123456789abcdef/start", Some(&c)).await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::NOT_FOUND, "No such workspace"));
    assert_eq!(t.get("/app/w/0123456789abcdef0123456789abcdef/status", Some(&c)).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "BUG: POST /app/new (dash::create) has no Origin check, so another site can create workspaces"]
async fn creating_a_workspace_from_another_site_is_refused() {
    let t = TestApp::new();
    let (_, c) = t.user("ada@example.org");
    let r = t.post_form("/app/new", "name=Planted", Some(&c), Some("https://evil.example")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(count(&t, "SELECT count(*) FROM workspaces"), 0);
}

// ------------------------------------------------------------------ install files

#[tokio::test]
async fn install_script_is_served_with_this_dashboard_address() {
    let t = TestApp::new();
    let r = t.get("/install.sh", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-type"], "text/x-shellscript; charset=utf-8");
    assert!(r.body.starts_with("#!/bin/sh\n"));
    assert!(r.body.contains(&format!("DASH=\"{BASE}\"\n")));
    assert!(!r.body.contains("__ROT8_URL__"));
    assert_eq!(r.body.len(), INSTALL_SH.len() - "__ROT8_URL__".len() + BASE.len(), "only the placeholder changes");
}

#[tokio::test]
async fn kubernetes_manifest_is_served_with_this_dashboard_address() {
    let t = TestApp::new();
    let r = t.get("/kubernetes.yaml", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-type"], "application/yaml; charset=utf-8");
    assert!(r.body.contains(&format!("value: \"{BASE}\"")));
    assert!(r.body.contains(&format!("kubectl apply -f {BASE}/kubernetes.yaml")));
    assert!(!r.body.contains("__ROT8_URL__"));
    assert!(r.body.contains("kind: ServiceAccount"));
}
