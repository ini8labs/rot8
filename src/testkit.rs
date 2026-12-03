//! Shared helpers for the in-crate tests: the whole web app on a temporary database, driven in memory.
//! Nothing here opens a network port.
#![allow(dead_code)]
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use tower::ServiceExt;

pub struct TestApp {
    pub router: Router,
    pub state: crate::live::DashState,
    pub dir: tempfile::TempDir,
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Resp {
    /// The Location header of a redirect ("" if none).
    pub fn location(&self) -> String { self.headers.get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_string() }
    /// The `name=value` part of the first Set-Cookie header ("" if none).
    pub fn set_cookie(&self) -> String {
        self.headers.get("set-cookie").and_then(|v| v.to_str().ok()).and_then(|v| v.split(';').next()).unwrap_or("").to_string()
    }
    pub fn json(&self) -> serde_json::Value { serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null) }
}

/// The configuration every in-process test runs with, whatever the developer's environment holds:
/// the local default address, no Google sign-in, no email service, and endpoints on the discard
/// port of 127.0.0.1, so nothing can reach Google or Resend even if a test turns them on.
pub fn test_config() -> crate::auth::Config {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    crate::auth::Config {
        base_url: "http://localhost:8088".into(),
        google: None,
        google_token_url: "http://127.0.0.1:9/token".into(),
        google_userinfo_url: "http://127.0.0.1:9/userinfo".into(),
        mail: None,
        resend_url: "http://127.0.0.1:9/emails".into(),
        http: reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(5)).build().unwrap(),
    }
}

impl TestApp {
    pub fn new() -> Self {
        Self::with_config(test_config())
    }

    /// The app with a given configuration (start from `test_config()`).
    pub fn with_config(config: crate::auth::Config) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = crate::server::state(dir.path().join("rot8-test.db").to_str().unwrap(), config).unwrap();
        TestApp { router: crate::server::router(state.clone()), state, dir }
    }

    pub fn db(&self) -> &crate::dash::Db { &self.state.db }

    /// A user with a live session: returns (user id, "rot8_session=..." cookie).
    pub fn user(&self, email: &str) -> (i64, String) {
        let id = crate::auth::upsert_user(&self.state.db, email, "", None);
        let c = crate::auth::session_cookie(id, &self.state.db, &self.state.config);
        (id, c.split(';').next().unwrap().to_string())
    }

    /// A workspace owned by `user_id`: returns (workspace id, legacy upload key, view token).
    /// Only the key's hash is stored, as the app does.
    pub fn workspace(&self, user_id: i64, name: &str) -> (i64, String, String) {
        let ((key, stored), view) = (crate::dash::new_upload_key(), hex::encode(rand::random::<[u8; 16]>()));
        let c = self.state.db.lock().unwrap();
        c.execute("INSERT INTO workspaces (name, upload_key, view, created) VALUES (?1, ?2, ?3, ?4)", rusqlite::params![name, stored, view, crate::now_string()]).unwrap();
        let id = c.last_insert_rowid();
        c.execute("INSERT INTO members (ws, user_id, role) VALUES (?1, ?2, 'owner')", rusqlite::params![id, user_id]).unwrap();
        (id, key, view)
    }

    pub async fn send(&self, method: Method, path: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Resp {
        let mut b = Request::builder().method(method).uri(path);
        for (k, v) in headers { b = b.header(*k, *v); }
        let res = self.router.clone().oneshot(b.body(Body::from(body)).unwrap()).await.unwrap();
        let (parts, body) = res.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        Resp { status: parts.status, headers: parts.headers, body: String::from_utf8_lossy(&bytes).into_owned() }
    }

    pub async fn get(&self, path: &str, cookie: Option<&str>) -> Resp {
        let h: Vec<(&str, &str)> = cookie.map(|c| vec![("cookie", c)]).unwrap_or_default();
        self.send(Method::GET, path, &h, vec![]).await
    }

    pub async fn post_form(&self, path: &str, form: &str, cookie: Option<&str>, origin: Option<&str>) -> Resp {
        let mut h = vec![("content-type", "application/x-www-form-urlencoded")];
        if let Some(c) = cookie { h.push(("cookie", c)); }
        if let Some(o) = origin { h.push(("origin", o)); }
        self.send(Method::POST, path, &h, form.as_bytes().to_vec()).await
    }

    pub async fn post_json(&self, path: &str, json: &serde_json::Value, bearer: Option<&str>) -> Resp {
        let auth = bearer.map(|k| format!("Bearer {k}"));
        let mut h = vec![("content-type", "application/json")];
        if let Some(a) = auth.as_deref() { h.push(("authorization", a)); }
        self.send(Method::POST, path, &h, serde_json::to_vec(json).unwrap()).await
    }
}

impl TestApp {
    /// The single number an SQL query returns (a count, usually).
    pub fn count(&self, sql: &str) -> i64 {
        self.db().lock().unwrap().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// True when `needle` appears in any value of any table (text, blob or number).
    pub fn db_contains(&self, needle: &str) -> bool {
        use rusqlite::types::Value;
        let c = self.db().lock().unwrap();
        let tables: Vec<String> = c.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").unwrap()
            .query_map([], |r| r.get(0)).unwrap().map(|x| x.unwrap()).collect();
        for tb in tables {
            let mut st = c.prepare(&format!("SELECT * FROM \"{tb}\"")).unwrap();
            let n = st.column_count();
            let mut rows = st.query([]).unwrap();
            while let Some(r) = rows.next().unwrap() {
                for i in 0..n {
                    let s = match r.get::<_, Value>(i).unwrap() {
                        Value::Text(s) => s,
                        Value::Blob(b) => String::from_utf8_lossy(&b).into_owned(),
                        Value::Integer(v) => v.to_string(),
                        Value::Real(v) => v.to_string(),
                        Value::Null => continue,
                    };
                    if s.contains(needle) { return true; }
                }
            }
        }
        false
    }
}

/// Percent-encodes everything but ASCII letters and digits (form bodies and query strings).
pub fn form_enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// A self-signed certificate and key for `names` (generated at test time; no key material is committed).
pub fn self_signed(names: &[&str]) -> (String, String) {
    let k = rcgen::generate_simple_self_signed(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
    (k.cert.pem(), k.signing_key.serialize_pem())
}

#[tokio::test]
async fn testkit_drives_the_app_in_memory() {
    let t = TestApp::new();
    assert_eq!(t.get("/", None).await.status, StatusCode::OK);
    let r = t.get("/app", None).await;
    assert!(r.status.is_redirection() && r.location().starts_with("/signin"), "signed-out /app should go to sign-in");
    let (uid, cookie) = t.user("tester@example.com");
    let (_, _, view) = t.workspace(uid, "Test workspace");
    let r = t.get(&format!("/app/w/{view}"), Some(&cookie)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Test workspace"));
    let (pem, key) = self_signed(&["localhost"]);
    assert!(pem.contains("BEGIN CERTIFICATE") && key.contains("PRIVATE KEY"));
}
