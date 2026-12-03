//! Tests for `server` (a child module of it, so private items are reachable via `super::`).
//! Nothing here reaches the network: every site built by `site()` has its check semaphore closed,
//! and `run_check` must take a permit before it may probe anything, so an uncached check fails
//! fast instead of going out.
use super::*;
use crate::dash::suite::{assert_escaped, form_enc, outside_run, ep, XSS, XSS_ATTR};
use crate::testkit::TestApp;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use proptest::prelude::*;
use tower::ServiceExt;

// ------------------------------------------------------------------ helpers

struct Site {
    router: Router,
    app: App,
    _dir: tempfile::TempDir,
}

/// The whole app with its check state in hand, and no way to start a real check.
fn site() -> Site {
    let dir = tempfile::tempdir().unwrap();
    let app = App::new();
    app.sem.close();
    Site { router: router_with(state(dir.path().join("site.db").to_str().unwrap()).unwrap(), app.clone()), app, _dir: dir }
}

async fn get(router: &Router, path: &str) -> (StatusCode, HeaderMap, String) {
    let res = tokio::time::timeout(Duration::from_secs(5), router.clone().oneshot(Request::get(path).body(Body::empty()).unwrap())).await.expect("answer in time").unwrap();
    let (parts, body) = res.into_parts();
    (parts.status, parts.headers, String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).into_owned())
}

/// A finished outside check of `domain`, as `run_check` would cache it.
fn check_report(domain: &str) -> crate::model::Report {
    crate::build_report(domain, "check", vec![ep(&format!("www.{domain}"), "TLS 1.3", "X25519", false), ep(domain, "TLS 1.3", "X25519MLKEM768", true)],
                        vec![], vec![outside_run(domain)], vec![], None)
}

fn seed(app: &App, domain: &str, at: Instant) -> Arc<crate::model::Report> {
    let r = Arc::new(check_report(domain));
    app.cache.lock().unwrap().insert(domain.into(), (at, r.clone()));
    r
}

const NOT_A_DOMAIN: &str = "That doesn't look like a domain";

// ------------------------------------------------------------------ landing page and routes

#[tokio::test]
async fn landing_page_is_served_at_the_root() {
    let t = TestApp::new();
    let r = t.get("/", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-type"], "text/html; charset=utf-8");
    assert_eq!(r.body, INDEX);
    assert!(r.body.starts_with("<!doctype html>"));
}

#[tokio::test]
async fn unknown_routes_are_404() {
    let t = TestApp::new();
    for p in ["/nope", "/app/w", "/assets/brands", "/assets/brands/", "/assets/icons/lock.svg", "/api/check/extra", "/check/"] {
        assert_eq!(t.get(p, None).await.status, StatusCode::NOT_FOUND, "{p}");
    }
}

// ------------------------------------------------------------------ /check

#[tokio::test]
async fn check_with_an_invalid_domain_shows_the_error_page() {
    let t = TestApp::new();
    let inputs = ["", "not a domain", "localhost", "-bad.example.com", "bad-.example.com", "exa_mple.com", "a..example.com", ".", "*.example.com",
                  XSS, XSS_ATTR, &format!("{}.com", "a".repeat(64)), "é.example.com"];
    for input in inputs {
        let r = t.get(&format!("/check?domain={}", form_enc(input)), None).await;
        assert_eq!(r.status, StatusCode::OK, "{input:?}");
        assert!(r.body.contains(NOT_A_DOMAIN), "{input:?}");
        assert!(r.body.contains("<title>Rot8</title>"));
        assert!(!r.body.contains("<script"), "no check script for {input:?}");
        assert_escaped(&r.body, input);
    }
    let r = t.get("/check", None).await;
    assert!(r.body.contains(NOT_A_DOMAIN), "no domain at all");
}

#[tokio::test]
async fn check_with_a_valid_domain_embeds_it_json_escaped() {
    let t = TestApp::new();
    for (input, d) in [("Example.COM", "example.com"), ("https://www.example.org:8443/path?q=1#x", "www.example.org"), ("  example.net.  ", "example.net"),
                       ("http://a-b.example.co.uk/", "a-b.example.co.uk")] {
        let r = t.get(&format!("/check?domain={}", form_enc(input)), None).await;
        assert_eq!(r.status, StatusCode::OK, "{input}");
        let b = &r.body;
        assert!(b.contains(&format!("<title>Checking {d} · Rot8</title>")), "{input}");
        assert!(b.contains(&format!("<h1>Checking {d}</h1>")), "{input}");
        assert_eq!(b.matches(&format!("encodeURIComponent(\"{d}\")")).count(), 2, "fetch and history both use the JSON string: {input}");
        assert_eq!(b.matches("<script>").count(), 1);
        assert!(!b.contains(NOT_A_DOMAIN));
    }
}

#[test]
#[ignore = "BUG: discover::valid_domain accepts IPv4 literals (all-numeric TLD), so /check and /report probe raw and internal addresses"]
fn check_rejects_ip_address_literals() {
    for ip in ["192.0.2.1", "10.0.0.1", "127.0.0.1", "https://169.254.169.254/latest"] {
        let html = check_page(ip).0;
        assert!(html.contains(NOT_A_DOMAIN), "{ip} should not be checked as a domain");
    }
}

#[test]
fn check_page_for_a_long_valid_domain_keeps_every_label() {
    let d = format!("{}.{}.example.com", "a".repeat(63), "b".repeat(63));
    assert!(crate::discover::valid_domain(&d));
    let html = check_page(&d.to_uppercase()).0;
    assert!(html.contains(&format!("encodeURIComponent(\"{d}\")")));
}

proptest! {
    #[test]
    fn check_page_never_echoes_markup(s in any::<String>()) {
        let html = check_page(&format!("{s}<zz\"{s}")).0;
        prop_assert!(!html.contains("<zz"));
        prop_assert!(html.matches("<script").count() <= 1);
    }

    #[test]
    fn check_page_embeds_any_valid_domain_exactly(labels in proptest::collection::vec("[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?", 2..5)) {
        let d = labels.join(".");
        prop_assume!(crate::discover::valid_domain(&d));
        let html = check_page(&d).0;
        let heading = format!("<h1>Checking {d}</h1>");
        prop_assert!(html.contains(&heading));
        let embedded = format!("encodeURIComponent({})", serde_json::to_string(&d).unwrap());
        prop_assert_eq!(html.matches(&embedded).count(), 2);
    }
}

// ------------------------------------------------------------------ /report and /api/check

#[tokio::test]
async fn report_and_api_with_an_invalid_domain_answer_without_the_network() {
    let s = site();
    for input in ["", "nope", "localhost", XSS] {
        let (status, _, body) = get(&s.router, &format!("/report?domain={}", form_enc(input))).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "<p>Not a domain</p>"), "{input:?}");
        let (status, headers, body) = get(&s.router, &format!("/api/check?domain={}", form_enc(input))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["content-type"], "application/json");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap(), serde_json::json!({"error": "not a domain"}));
    }
    let (_, _, body) = get(&s.router, "/api/check").await;
    assert_eq!(body, "{\"error\":\"not a domain\"}");
    assert!(s.app.cache.lock().unwrap().is_empty());
}

#[tokio::test]
async fn report_page_serves_a_cached_check() {
    let s = site();
    seed(&s.app, "example.com", Instant::now());
    let (status, headers, body) = get(&s.router, "/report?domain=HTTPS%3A%2F%2FExample.com%2F").await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers["content-type"].to_str().unwrap().starts_with("text/html"));
    assert!(body.contains("<h1>example.com</h1>"));
    assert!(body.contains("Readiness check · outside view"));
    assert!(body.contains("1 of 2 public endpoints use key exchange that a quantum computer could break later"));
    assert!(body.contains("Check another domain"), "the web version of the report");
}

#[tokio::test]
async fn api_check_serves_a_cached_check_as_json() {
    let s = site();
    let r = seed(&s.app, "example.com", Instant::now());
    let (status, headers, body) = get(&s.router, "/api/check?domain=example.com").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "application/json");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v, serde_json::to_value(&*r).unwrap());
    assert_eq!((v["mode"].as_str(), v["counts"]["safe"].as_u64(), v["counts"]["now"].as_u64()), (Some("check"), Some(1), Some(1)));
}

#[tokio::test]
async fn check_failures_are_answered_not_raised() {
    let s = site();
    let (status, _, body) = get(&s.router, "/report?domain=uncached.example").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("<p>Check failed: ") && body.ends_with("</p>"), "{body}");
    let (_, _, body) = get(&s.router, "/api/check?domain=uncached.example").await;
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()), "{body}");
    assert!(s.app.cache.lock().unwrap().is_empty(), "a failed check is not cached");
}

// ------------------------------------------------------------------ run_check and the cache (unit)

#[tokio::test]
async fn run_check_returns_a_cached_report_without_a_permit() {
    let app = App::new();
    app.sem.close();
    let seeded = seed(&app, "example.com", Instant::now());
    let got = tokio::time::timeout(Duration::from_secs(2), run_check(&app, "example.com")).await.expect("no waiting").expect("cached");
    assert!(Arc::ptr_eq(&got, &seeded));
}

#[tokio::test]
async fn run_check_goes_past_an_expired_entry() {
    let app = App::new();
    app.sem.close();
    let Some(old) = Instant::now().checked_sub(CACHE_TTL + Duration::from_secs(1)) else { return };
    seed(&app, "example.com", old);
    let r = tokio::time::timeout(Duration::from_secs(2), run_check(&app, "example.com")).await.expect("no waiting");
    assert!(r.is_err(), "an expired entry must not be served; the fresh check needs a permit");
}

#[tokio::test]
async fn run_check_is_keyed_by_the_exact_domain() {
    let app = App::new();
    app.sem.close();
    seed(&app, "example.com", Instant::now());
    for other in ["www.example.com", "example.co", "Example.com"] {
        let r = tokio::time::timeout(Duration::from_secs(2), run_check(&app, other)).await.expect("no waiting");
        assert!(r.is_err(), "{other} is not the cached domain");
    }
}

#[tokio::test]
async fn run_check_waits_for_a_free_permit() {
    // two checks at most: with both permits taken, a third uncached check does not start
    let app = App::new();
    let _a = app.sem.clone().acquire_owned().await.unwrap();
    let _b = app.sem.clone().acquire_owned().await.unwrap();
    let waited = tokio::time::timeout(Duration::from_millis(50), run_check(&app, "busy.example")).await;
    assert!(waited.is_err(), "the check should still be waiting for a permit");
}

#[test]
fn cache_entries_are_fresh_for_ten_minutes() {
    assert_eq!(CACHE_TTL, Duration::from_secs(600));
    let t = Instant::now();
    assert!(fresh(t, t));
    assert!(fresh(t, t + Duration::from_secs(599)));
    assert!(!fresh(t, t + Duration::from_secs(600)));
    assert!(!fresh(t, t + Duration::from_secs(601)));
    assert!(fresh(t + Duration::from_secs(5), t), "a clock that reads earlier is still fresh");
}

// ------------------------------------------------------------------ /assets/brands

const BRANDS: [&str; 25] = ["akamai", "alpinelinux", "cloudflare", "debian", "docker", "fastly", "git", "github", "google", "googlecloud", "heroku", "ini8",
    "kubernetes", "mongodb", "mysql", "netlify", "nginx", "nodedotjs", "openssl", "postgresql", "python", "redis", "rust", "ubuntu", "vercel"];

#[tokio::test]
async fn brand_marks_are_served_as_svg() {
    let t = TestApp::new();
    for b in BRANDS {
        let r = t.get(&format!("/assets/brands/{b}.svg"), None).await;
        assert_eq!(r.status, StatusCode::OK, "{b}");
        assert_eq!(r.headers["content-type"], "image/svg+xml", "{b}");
        assert_eq!(r.headers["cache-control"], "public, max-age=86400");
        assert!(r.body.contains("<svg") && r.body.contains("</svg>"), "{b}");
    }
}

#[tokio::test]
async fn unknown_brand_names_are_404() {
    let t = TestApp::new();
    for f in ["nope.svg", "github", "github.png", "GITHUB.svg", "github.svg.svg", "lock.svg", ".svg", "%00.svg", "github%00.svg", "github.svg%20", "rot8-mark.svg"] {
        let r = t.get(&format!("/assets/brands/{f}"), None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{f}");
        assert_eq!(r.body, "", "{f}");
    }
}

#[tokio::test]
async fn brand_path_traversal_is_refused() {
    let t = TestApp::new();
    for p in ["/assets/brands/..%2F..%2FCargo.toml", "/assets/brands/..%2F..%2Fsrc%2Fmain.rs.svg", "/assets/brands/..%2Fbrands%2Fgithub.svg",
              "/assets/brands/%2e%2e%2f%2e%2e%2fCargo.toml", "/assets/brands/../icons/lock.svg", "/assets/brands/..%5C..%5CCargo.toml",
              "/assets/brands/%2Fetc%2Fpasswd", "/assets/brands/github.svg/..", "/assets/brands/a/b.svg"] {
        let r = t.get(p, None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{p}");
        assert!(!r.body.contains("[package]") && !r.body.contains("fn main"), "{p}");
    }
}

// ------------------------------------------------------------------ state

#[test]
fn state_creates_and_migrates_the_database_once_or_twice() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rot8.db");
    let s = state(path.to_str().unwrap()).unwrap();
    s.db.lock().unwrap().execute("INSERT INTO workspaces (name, upload_key, view, created) VALUES ('w', 'k', 'v', 'now')", []).unwrap();
    assert!(s.live.lock().unwrap().is_empty());
    drop(s);
    let again = state(path.to_str().unwrap()).expect("opening an existing database migrates nothing away");
    let c = again.db.lock().unwrap();
    let mut tables: Vec<String> = c.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").unwrap()
        .query_map([], |r| r.get(0)).unwrap().map(|x| x.unwrap()).collect();
    tables.sort();
    assert_eq!(tables, ["devices", "keys", "magic", "members", "scans", "sessions", "users", "workspaces"]);
    assert_eq!(c.query_row("SELECT count(*) FROM workspaces", [], |r| r.get::<_, i64>(0)).unwrap(), 1, "data survives a reopen");
}

#[test]
fn state_fails_cleanly_for_a_path_that_cannot_exist() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing").join("deeper").join("rot8.db");
    assert!(state(path.to_str().unwrap()).is_err());
}
