//! Tests for `auth` (a child module of it, so private items are reachable via `super::`).
//! Accounts end to end through the in-memory app (crate::testkit), plus the pure helpers.
//! Tests never set ROT8_BASE_URL, so the app runs on its local default, http://localhost:8088.
#![allow(unused_imports)]
use super::*;
use crate::testkit::{Resp, TestApp};
use axum::body::Body;
use axum::http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt;
use proptest::prelude::*;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const BASE: &str = "http://localhost:8088";
const LINK_USED: &str = "/signin?error=That%20link%20has%20expired%20or%20was%20already%20used.%20Ask%20for%20a%20new%20one.";
const NOT_AN_EMAIL: &str = "/signin?error=That%20doesn%27t%20look%20like%20an%20email%20address";
const TOO_MANY: &str = "/signin?error=Too%20many%20links%20sent.%20Try%20again%20in%20an%20hour.";
const NO_GOOGLE: &str = "/signin?error=Google%20sign-in%20is%20not%20set%20up%20on%20this%20server.";

// ------------------------------------------------------------------ helpers

/// Every Set-Cookie header in full (attributes included).
fn cookies(r: &Resp) -> Vec<String> {
    r.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_string()).collect()
}

fn random_hex() -> String { hex::encode(rand::random::<[u8; 16]>()) }

/// Sends a request built by hand (for header values TestApp's &str helpers cannot carry).
async fn send_raw(t: &TestApp, req: Request<Body>) -> Resp {
    let res = t.router.clone().oneshot(req).await.unwrap();
    let (parts, body) = res.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    Resp { status: parts.status, headers: parts.headers, body: String::from_utf8_lossy(&bytes).into_owned() }
}

/// Asks for a sign-in link the way the form does (no Origin header).
async fn ask_link(t: &TestApp, email: &str, next: Option<&str>) -> Resp {
    let mut form = format!("email={}", form_enc(email));
    if let Some(n) = next { form += &format!("&next={}", form_enc(n)); }
    t.post_form("/auth/email", &form, None, None).await
}

/// The token in the local-mode link on the "Check your email" page.
fn link_token(body: &str) -> String {
    const P: &str = "/auth/email/verify?token=";
    let at = body.find(P).expect("on a local address the page shows the sign-in link") + P.len();
    body[at..].chars().take_while(|c| c.is_ascii_hexdigit()).collect()
}

/// A sign-in link written directly (to control expiry and use).
fn magic_row(t: &TestApp, token: &str, email: &str, next: &str, expires: i64, used: i64) {
    t.db().lock().unwrap().execute("INSERT INTO magic (token_hash, email, next, expires, used) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![hash(token), email, next, expires, used]).unwrap();
}

/// A session written directly (to control expiry): returns the request cookie.
fn session_row(t: &TestApp, user_id: i64, expires: i64) -> String {
    let tok = random_hex();
    t.db().lock().unwrap().execute("INSERT INTO sessions (token_hash, user_id, expires) VALUES (?1, ?2, ?3)", params![hash(&tok), user_id, expires]).unwrap();
    format!("rot8_session={tok}")
}

/// The `name=value` part of a response's session cookie, as a request Cookie header.
fn request_cookie(r: &Resp) -> String {
    cookies(r).into_iter().find(|c| c.starts_with("rot8_session=")).expect("a session cookie").split(';').next().unwrap().to_string()
}

/// True when the cookie gets past the sign-in wall on /app.
async fn signed_in_with(t: &TestApp, cookie: &str) -> bool {
    let r = t.get("/app", Some(cookie)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    !r.location().starts_with("/signin")
}

fn report() -> serde_json::Value {
    serde_json::json!({"target": "example.com", "when": "1 December 2026, 10:00 UTC", "mode": "quick", "endpoints": [], "locks": [],
        "findings": 0, "score": 100, "counts": {"now": 0, "next": 0, "later": 0, "vendor": 0, "safe": 0}, "engines": [], "notes": []})
}

/// Starts the device flow: returns (device code, user code).
async fn start_device(t: &TestApp, name: &str) -> (String, String) {
    let r = t.post_json("/api/device/start", &serde_json::json!({"name": name}), None).await;
    assert_eq!(r.status, StatusCode::OK);
    let j = r.json();
    (j["device_code"].as_str().unwrap().to_string(), j["user_code"].as_str().unwrap().to_string())
}

async fn poll_device(t: &TestApp, device_code: &str) -> serde_json::Value {
    let r = t.post_json("/api/device/poll", &serde_json::json!({"device_code": device_code}), None).await;
    assert_eq!(r.status, StatusCode::OK);
    r.json()
}

async fn decide_device(t: &TestApp, cookie: &str, user_code: &str, ws: Option<&str>, decision: &str, origin: Option<&str>) -> Resp {
    let ws = ws.map(|w| format!("&ws={}", form_enc(w))).unwrap_or_default();
    t.post_form("/device", &format!("code={}{ws}&decision={decision}", form_enc(user_code)), Some(cookie), origin).await
}

fn device_status(t: &TestApp, user_code: &str) -> String {
    t.db().lock().unwrap().query_row("SELECT status FROM devices WHERE user_code = ?1", params![user_code], |r| r.get(0)).unwrap()
}

// ------------------------------------------------------------------ safe_next (open redirects)

#[test]
fn safe_next_keeps_same_site_paths() {
    for p in ["/app", "/app/w/x", "/app/w/0123abcd/locks?tab=now#top", "/device?code=ABCD-EFGH", "/", "/a b"] {
        assert_eq!(safe_next(p), p, "{p:?} is a same-site path");
    }
}

#[test]
fn safe_next_refuses_other_sites_and_schemes() {
    for p in ["//evil.example", "///evil.example", "//evil.example/app", "/\\evil.example", "/app\\..\\x", "\\\\evil.example", "https://evil.example",
              "http://evil.example/app", "javascript:alert(1)", "data:text/html,x", "evil.example", "app", "", " /app", "\t/app"] {
        assert_eq!(safe_next(p), "/app", "{p:?} must not be a post-sign-in destination");
    }
}

#[test]
fn safe_next_refuses_characters_browsers_strip_or_headers_cannot_carry() {
    // a browser removes tab, CR and LF from a Location: "/\t/evil.example" would become "//evil.example"
    for p in ["/\t/evil.example", "/\n/evil.example", "/\r\n/evil.example", "/app\r\nSet-Cookie: x=1", "/app\u{0}", "/app\u{7f}", "/\u{85}x", "/é", "/app/\u{2028}"] {
        assert_eq!(safe_next(p), "/app", "{p:?} must be refused");
    }
}

proptest! {
    #[test]
    fn safe_next_always_returns_a_single_slash_path_that_fits_a_header(
        prefix in prop::sample::select(vec!["", "/", "//", "/\\", "\\\\", "/\t/", "/\n", "https://", "javascript:", "/app"]),
        rest in any::<String>(),
    ) {
        let input = format!("{prefix}{rest}");
        let out = safe_next(&input);
        prop_assert!(out.starts_with('/') && !out.starts_with("//"), "{out:?}");
        prop_assert!(!out.contains('\\'));
        prop_assert!(HeaderValue::try_from(out.clone()).is_ok(), "{out:?} must be a valid Location header");
        prop_assert!(out.bytes().all(|b| b != b'\t' && b != b'\r' && b != b'\n'));
        prop_assert!(out == input || out == "/app");
    }

    #[test]
    fn safe_next_keeps_every_plain_relative_path(p in "/[a-zA-Z0-9_.~?=&#%-][a-zA-Z0-9/_.~?=&#%-]{0,40}") {
        prop_assert_eq!(safe_next(&p), p);
    }
}

// ------------------------------------------------------------------ encoding helpers

#[test]
fn form_enc_and_urlenc_escape_reserved_characters() {
    assert_eq!(form_enc("a b&c=d/e?f+g#h%"), "a%20b%26c%3Dd%2Fe%3Ff%2Bg%23h%25");
    assert_eq!(urlenc("a b&c=d/e?f+g#h%"), "a%20b%26c%3Dd/e%3Ff%2Bg%23h%25");
    assert_eq!(form_enc("é"), "%C3%A9");
    assert_eq!(form_enc("AZaz09-_.~"), "AZaz09-_.~");
    assert_eq!(urlenc("/app/w/x"), "/app/w/x");
    assert_eq!(form_enc(""), "");
}

#[test]
fn percent_decode_decodes_two_hex_digit_escapes() {
    assert_eq!(percent_decode("%41%62"), b"Ab");
    assert_eq!(percent_decode("%2f%2F"), b"//");
    assert_eq!(percent_decode("a%20b"), b"a b");
    assert_eq!(percent_decode("%E2%82%ac"), "€".as_bytes());
    assert_eq!(percent_decode("%00%ff"), vec![0u8, 0xff]);
    assert_eq!(percent_decode("%%41"), b"%A");
}

#[test]
fn percent_decode_leaves_broken_escapes_as_they_are() {
    for s in ["%", "%4", "a%", "%zz", "%g1", "%1g", "100%", "%+1", "%+f", "%-1", "% 1", "%é1"] {
        assert_eq!(percent_decode(s), s.as_bytes(), "{s:?} has no valid escape");
    }
}

proptest! {
    #[test]
    fn form_enc_round_trips_and_emits_only_unreserved_characters(s in any::<String>()) {
        let e = form_enc(&s);
        prop_assert_eq!(percent_decode(&e), s.as_bytes().to_vec());
        prop_assert!(e.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~%".contains(&b)), "{}", e);
        let b = e.as_bytes();
        for (i, _) in e.match_indices('%') {
            prop_assert!(i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() && !b[i + 1].is_ascii_lowercase() && !b[i + 2].is_ascii_lowercase());
        }
    }

    #[test]
    fn urlenc_round_trips_and_keeps_only_slashes_as_is(s in any::<String>()) {
        let e = urlenc(&s);
        prop_assert_eq!(percent_decode(&e), s.as_bytes().to_vec());
        prop_assert!(e.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.~/%".contains(&b)), "{}", e);
        prop_assert_eq!(e.matches('/').count(), s.matches('/').count());
    }

    #[test]
    fn percent_decode_never_panics_or_grows(s in any::<String>()) {
        let d = percent_decode(&s);
        prop_assert!(d.len() <= s.len());
        if !s.contains('%') { prop_assert_eq!(d, s.as_bytes().to_vec()); }
    }

    #[test]
    fn percent_decode_keeps_text_without_valid_escapes(s in "(%[g-zG-Z+ !.-]|[a-z0-9+/ ])*") {
        prop_assert_eq!(percent_decode(&s), s.as_bytes().to_vec());
    }
}

// ------------------------------------------------------------------ small pure helpers

#[test]
fn hash_is_lowercase_hex_sha256() {
    assert_eq!(hash(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(hash("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

#[test]
fn tokens_are_64_hex_characters_and_never_repeat() {
    let all: std::collections::HashSet<String> = (0..200).map(|_| token()).collect();
    assert_eq!(all.len(), 200);
    assert!(all.iter().all(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())));
}

#[test]
fn user_codes_are_two_groups_of_four_unambiguous_characters() {
    const ALPHABET: &str = "BCDFGHJKLMNPQRSTVWXZ23456789";
    for _ in 0..500 {
        let c = user_code();
        assert_eq!(c.len(), 9, "{c}");
        assert_eq!(&c[4..5], "-", "{c}");
        assert!(c[..4].chars().chain(c[5..].chars()).all(|x| ALPHABET.contains(x)), "{c} uses only the unambiguous alphabet");
    }
}

#[test]
fn cookie_reads_only_the_named_cookie() {
    let h = |v: &[&str]| { let mut m = HeaderMap::new(); for x in v { m.append(header::COOKIE, HeaderValue::from_str(x).unwrap()); } m };
    assert_eq!(cookie(&h(&["a=1; rot8_session=abc; b=2"]), "rot8_session").as_deref(), Some("abc"));
    assert_eq!(cookie(&h(&["a=1", "rot8_session=def"]), "rot8_session").as_deref(), Some("def"));
    assert_eq!(cookie(&h(&["xrot8_session=abc; rot8_sessionx=1"]), "rot8_session"), None);
    assert_eq!(cookie(&h(&["rot8_oauth=s|%2Fapp"]), "rot8_oauth").as_deref(), Some("s|%2Fapp"));
    assert_eq!(cookie(&h(&[]), "rot8_session"), None);
}

#[test]
fn local_url_matches_only_this_machine() {
    for u in ["http://localhost:8088", "http://localhost", "https://localhost:8443/app", "http://127.0.0.1:9000", "http://127.0.0.1", "http://localhost:"] {
        assert!(local_url(u), "{u} is local");
    }
    // a prefix or substring test would call all of these local (and show sign-in links on the page)
    for u in ["http://localhost.example.com", "https://localhost.corp.internal:8088", "http://127.0.0.1.example.com", "http://localhost:80@evil.example",
              "https://rot8.example.com/?r=://localhost", "ftp://localhost", "localhost:8088", "http://user@localhost", "http://localhost:8o", ""] {
        assert!(!local_url(u), "{u} is not local");
    }
}

#[test]
fn origin_ok_on_a_public_address_accepts_exactly_that_address() {
    let base = "https://rot8.example.com";
    assert!(origin_ok(base, base));
    for o in ["http://rot8.example.com", "https://rot8.example.com.evil.example", "https://evil.example", "http://localhost:8088", "http://127.0.0.1", "null", ""] {
        assert!(!origin_ok(o, base), "{o} is another site");
    }
}

#[test]
fn origin_ok_on_a_local_address_accepts_any_local_http_page_only() {
    for o in [BASE, "http://localhost:3000", "http://localhost", "http://127.0.0.1:8088"] {
        assert!(origin_ok(o, BASE), "{o} is this machine");
    }
    for o in ["http://localhost.evil.example", "http://localhost.evil.example:8088", "http://127.0.0.1.evil.example", "https://localhost:8088",
              "https://evil.example", "null", ""] {
        assert!(!origin_ok(o, BASE), "{o} is another site");
    }
}

#[test]
fn session_cookie_header_is_httponly_lax_site_wide_and_secure_only_on_https() {
    assert_eq!(session_cookie_header("abc", false), "rot8_session=abc; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000");
    assert_eq!(session_cookie_header("abc", true), "rot8_session=abc; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000; Secure");
}

#[test]
fn oauth_cookie_is_short_lived_and_scoped_to_the_google_paths() {
    assert_eq!(oauth_cookie("st", "/app/w/x?a=1", false), "rot8_oauth=st|/app/w/x%3Fa%3D1; Path=/auth/google; HttpOnly; SameSite=Lax; Max-Age=600");
    assert!(oauth_cookie("st", "/app", true).ends_with("; Max-Age=600; Secure"));
}

#[test]
fn google_auth_url_carries_the_client_state_and_callback() {
    let u = reqwest::Url::parse(&google_auth_url("client-123.apps.example", "https://rot8.example.com", "s7a7e")).unwrap();
    assert_eq!((u.scheme(), u.host_str(), u.path()), ("https", Some("accounts.google.com"), "/o/oauth2/v2/auth"));
    let q: std::collections::HashMap<String, String> = u.query_pairs().into_owned().collect();
    assert_eq!(q["client_id"], "client-123.apps.example");
    assert_eq!(q["redirect_uri"], "https://rot8.example.com/auth/google/callback");
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["scope"], "openid email profile");
    assert_eq!(q["state"], "s7a7e");
    assert_eq!(q["prompt"], "select_account");
    assert_eq!(q.len(), 6);
}

#[test]
fn oauth_state_and_destination_round_trip_through_the_cookie() {
    let next = "/app/w/abc/locks?tab=now&q=a b";
    let c = oauth_cookie("st4te", next, false);
    let saved = c.strip_prefix("rot8_oauth=").unwrap().split(';').next().unwrap();
    assert_eq!(check_callback(saved, Some("st4te"), Some("auth-code")), Ok(("auth-code".to_string(), next.to_string())));
}

#[test]
fn callback_with_a_missing_or_wrong_state_is_refused() {
    const EXPIRED: &str = "Sign-in expired. Please try again.";
    assert_eq!(check_callback("", Some("st4te"), Some("c")), Err(EXPIRED), "no saved cookie");
    assert_eq!(check_callback("st4te|%2Fapp", None, Some("c")), Err(EXPIRED), "no state from Google");
    assert_eq!(check_callback("st4te|%2Fapp", Some("st4tf"), Some("c")), Err(EXPIRED), "wrong state");
    assert_eq!(check_callback("st4te|%2Fapp", Some("st4t"), Some("c")), Err(EXPIRED), "a prefix is not the state");
    assert_eq!(check_callback("|%2Fapp", Some(""), Some("c")), Err(EXPIRED), "an empty state never matches");
    assert_eq!(check_callback("st4te", Some("st4te"), Some("c")), Err(EXPIRED), "a cookie without the separator is not trusted");
}

#[test]
fn callback_without_a_code_is_refused() {
    assert_eq!(check_callback("st4te|%2Fapp", Some("st4te"), None), Err("Google did not sign you in."));
}

#[test]
fn callback_destination_is_made_safe_after_decoding() {
    let next = |saved: &str| check_callback(saved, Some("s"), Some("c")).unwrap().1;
    assert_eq!(next("s|%2Fapp%2Fw%2Fx"), "/app/w/x");
    assert_eq!(next("s|%2F%2Fevil.example"), "/app");
    assert_eq!(next("s|%2F%09%2Fevil.example"), "/app");
    assert_eq!(next("s|%2F%5Cevil.example"), "/app");
    assert_eq!(next("s|https%3A%2F%2Fevil.example"), "/app");
    assert_eq!(next("s|"), "/app");
}

#[test]
fn mail_notice_shows_the_link_only_on_a_local_address() {
    let link = "http://localhost:8088/auth/email/verify?token=ab\"<cd";
    let local = mail_notice(&Ok(false), true, "a@example.com", link);
    assert!(local.contains("Local mode") && local.contains("token=ab&quot;&lt;cd") && !local.contains("ab\"<cd"), "{local}");
    let hosted = mail_notice(&Ok(false), false, "a@example.com", link);
    assert!(hosted.contains("Email sign-in is not set up on this server yet.") && !hosted.contains("token="), "{hosted}");
    let failed = mail_notice(&Err(anyhow::anyhow!("email service answered 500")), false, "a@example.com", link);
    assert!(failed.contains("could not be sent") && !failed.contains("token="), "{failed}");
    assert!(mail_notice(&Err(anyhow::anyhow!("down")), true, "a@example.com", link).contains("token="));
    assert_eq!(mail_notice(&Ok(true), false, "a@example.com", link), "");
    assert_eq!(mail_notice(&Ok(true), true, "a@example.com", link), "", "a sent email is never echoed on the page");
}

// ------------------------------------------------------------------ the sign-in page

#[tokio::test]
async fn signin_page_renders_the_email_form_without_a_google_button() {
    let t = TestApp::new();
    let r = t.get("/signin", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers["content-type"].to_str().unwrap().starts_with("text/html"));
    assert!(r.body.contains("<title>Sign in · Rot8</title>"));
    assert!(r.body.contains(r#"<form method="post" action="/auth/email">"#));
    assert!(r.body.contains(r#"name="next" value="/app""#));
    assert!(r.body.contains(r#"name="email" type="email" required"#));
    assert!(!r.body.contains("/auth/google"), "no Google client is configured");
}

#[tokio::test]
async fn signin_keeps_a_safe_next_and_drops_an_unsafe_one() {
    let t = TestApp::new();
    assert!(t.get("/signin?next=/app/w/abc", None).await.body.contains(r#"name="next" value="/app/w/abc""#));
    for bad in ["//evil.example", "https://evil.example", "/%5Cevil.example", "javascript:alert(1)", "/%09/evil.example"] {
        let r = t.get(&format!("/signin?next={bad}"), None).await;
        assert!(r.body.contains(r#"name="next" value="/app""#), "{bad} must be replaced by /app");
        assert!(!r.body.contains("evil.example"), "{bad} must not reach the page");
    }
}

#[tokio::test]
async fn signin_escapes_the_error_message() {
    let t = TestApp::new();
    let r = t.get("/signin?error=%3Cscript%3Ealert(1)%3C%2Fscript%3E%22", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot;"));
    assert!(!r.body.contains("<script>alert"));
}

#[tokio::test]
async fn signin_sends_a_signed_in_user_straight_on_to_a_safe_next() {
    let t = TestApp::new();
    let (_, c) = t.user("ada@example.com");
    let r = t.get("/signin?next=/app/w/abc", Some(&c)).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/app/w/abc"));
    for bad in ["//evil.example", "https://evil.example", "/%5Cevil.example", "/%09/evil.example", "/%0d%0aSet-Cookie:%20x=1", "/%C3%A9"] {
        let r = t.get(&format!("/signin?next={bad}"), Some(&c)).await;
        assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/app"), "next={bad}");
        assert!(cookies(&r).is_empty());
    }
}

// ------------------------------------------------------------------ email sign-in

#[tokio::test]
async fn email_link_is_shown_locally_and_signs_in_exactly_once() {
    let t = TestApp::new();
    let r = ask_link(&t, "ada@example.com", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("<h1>Check your email</h1>") && r.body.contains("<b style=\"color:var(--ink)\">ada@example.com</b>"));
    assert!(r.body.contains("Local mode"), "no mail service and a local address: the link is on the page");
    let token = link_token(&r.body);
    assert_eq!(token.len(), 64);
    assert!(r.body.contains(&format!("{BASE}/auth/email/verify?token={token}")));
    assert_eq!(t.count("SELECT count(*) FROM magic"), 1);
    assert!(!t.db_contains(&token), "only the token's hash is stored");

    let first = t.get(&format!("/auth/email/verify?token={token}"), None).await;
    assert_eq!((first.status, first.location().as_str()), (StatusCode::SEE_OTHER, "/app"));
    let c = request_cookie(&first);
    assert!(signed_in_with(&t, &c).await);
    assert_eq!(t.count("SELECT count(*) FROM users WHERE email = 'ada@example.com'"), 1);

    let again = t.get(&format!("/auth/email/verify?token={token}"), None).await;
    assert_eq!((again.status, again.location().as_str()), (StatusCode::SEE_OTHER, LINK_USED));
    assert!(cookies(&again).is_empty(), "a used link signs nobody in");
    assert_eq!(t.count("SELECT count(*) FROM sessions"), 1);
}

#[tokio::test]
async fn email_link_returns_to_the_page_asked_for_and_only_on_this_site() {
    let t = TestApp::new();
    for (next, to) in [("/app/w/abc/locks", "/app/w/abc/locks"), ("//evil.example", "/app"), ("https://evil.example", "/app"),
                       ("/\t/evil.example", "/app"), ("/\r\nSet-Cookie: x=1", "/app"), ("/é", "/app")] {
        let token = link_token(&ask_link(&t, &format!("{}@example.com", random_hex()), Some(next)).await.body);
        let r = t.get(&format!("/auth/email/verify?token={token}"), None).await;
        assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, to), "next={next:?}");
        assert!(!cookies(&r).is_empty(), "next={next:?} still signs in");
    }
}

#[tokio::test]
async fn email_session_cookie_is_httponly_lax_site_wide_and_not_secure_on_http() {
    let t = TestApp::new();
    let token = link_token(&ask_link(&t, "ada@example.com", None).await.body);
    let r = t.get(&format!("/auth/email/verify?token={token}"), None).await;
    let all = cookies(&r);
    assert_eq!(all.len(), 1);
    let parts: Vec<&str> = all[0].split("; ").collect();
    let value = parts[0].strip_prefix("rot8_session=").unwrap();
    assert!(value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(&parts[1..], ["Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=2592000"], "no Secure flag on {BASE}");
    let expires: i64 = t.db().lock().unwrap().query_row("SELECT expires FROM sessions WHERE token_hash = ?1", params![hash(value)], |r| r.get(0)).unwrap();
    assert!((expires - (now() + 30 * 86400)).abs() <= 5, "the session lasts 30 days");
}

#[tokio::test]
async fn unknown_and_malformed_sign_in_tokens_are_refused() {
    let t = TestApp::new();
    let zeros = format!("token={}", "0".repeat(64));
    for q in ["token=deadbeef", "token=", zeros.as_str()] {
        let r = t.get(&format!("/auth/email/verify?{q}"), None).await;
        assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, LINK_USED), "{q}");
        assert!(cookies(&r).is_empty());
    }
    assert_eq!(t.get("/auth/email/verify", None).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.count("SELECT count(*) FROM users"), 0);
}

#[tokio::test]
async fn expired_or_used_sign_in_links_are_refused() {
    let t = TestApp::new();
    let (expired, used, fresh) = (random_hex(), random_hex(), random_hex());
    magic_row(&t, &expired, "late@example.com", "/app", now() - 1, 0);
    magic_row(&t, &used, "twice@example.com", "/app", now() + 600, 1);
    magic_row(&t, &fresh, "fresh@example.com", "/app/w/x", now() + 600, 0);
    for tok in [&expired, &used] {
        let r = t.get(&format!("/auth/email/verify?token={tok}"), None).await;
        assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, LINK_USED));
        assert!(cookies(&r).is_empty());
    }
    assert_eq!(t.count("SELECT count(*) FROM users"), 0, "refused links create no account");
    let r = t.get(&format!("/auth/email/verify?token={fresh}"), None).await;
    assert_eq!(r.location(), "/app/w/x", "the control row in the same table works");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn email_link_clicked_many_times_at_once_signs_in_only_once() {
    let t = TestApp::new();
    let tok = random_hex();
    magic_row(&t, &tok, "ada@example.com", "/app", now() + 600, 0);
    let n = 16;
    let gate = Arc::new(tokio::sync::Barrier::new(n));
    let tasks: Vec<_> = (0..n).map(|_| {
        let (router, gate, uri) = (t.router.clone(), gate.clone(), format!("/auth/email/verify?token={tok}"));
        tokio::spawn(async move {
            gate.wait().await;
            let res = router.oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
            res.headers().contains_key("set-cookie")
        })
    }).collect();
    let signed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut k = 0;
        for task in tasks { if task.await.unwrap() { k += 1; } }
        k
    }).await.expect("all clicks answered");
    assert_eq!(signed, 1);
    assert_eq!(t.count("SELECT count(*) FROM sessions"), 1);
}

#[tokio::test]
async fn email_address_is_trimmed_and_lowercased() {
    let t = TestApp::new();
    let r = ask_link(&t, "  Ada@Example.COM ", None).await;
    assert!(r.body.contains(">ada@example.com</b>"));
    let token = link_token(&r.body);
    t.get(&format!("/auth/email/verify?token={token}"), None).await;
    assert_eq!(t.count("SELECT count(*) FROM users WHERE email = 'ada@example.com'"), 1);
}

#[tokio::test]
async fn malformed_email_addresses_are_refused() {
    let t = TestApp::new();
    for e in ["not-an-email", "user@localhost", "", "   ", "a@b@c.example", "@"] {
        let r = ask_link(&t, e, None).await;
        assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, NOT_AN_EMAIL), "{e:?}");
    }
    assert_eq!(t.count("SELECT count(*) FROM magic"), 0);
}

#[tokio::test]
async fn email_addresses_may_be_254_characters_but_not_255() {
    let t = TestApp::new();
    let at = |n: usize| format!("{}@example.com", "a".repeat(n - "@example.com".len()));
    assert_eq!(ask_link(&t, &at(254), None).await.status, StatusCode::OK);
    let r = ask_link(&t, &at(255), None).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, NOT_AN_EMAIL));
}

#[tokio::test]
async fn email_address_is_escaped_on_the_check_page() {
    let t = TestApp::new();
    let r = ask_link(&t, "\"<b>x</b>\"@example.com", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("&quot;&lt;b&gt;x&lt;/b&gt;&quot;@example.com"));
    assert!(!r.body.contains("<b>x</b>"));
}

#[tokio::test]
async fn sign_in_links_are_limited_to_five_an_hour_per_address() {
    let t = TestApp::new();
    for i in 0..5 {
        assert_eq!(ask_link(&t, "ada@example.com", None).await.status, StatusCode::OK, "link {}", i + 1);
    }
    for e in ["ada@example.com", "ADA@example.com"] {
        let r = ask_link(&t, e, None).await;
        assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, TOO_MANY), "{e}");
    }
    assert_eq!(t.count("SELECT count(*) FROM magic"), 5);
    assert_eq!(ask_link(&t, "grace@example.com", None).await.status, StatusCode::OK, "the limit is per address");
}

#[tokio::test]
async fn only_links_from_the_last_hour_count_toward_the_limit() {
    let t = TestApp::new();
    // a link expires 15 minutes after it is made
    for _ in 0..5 {
        magic_row(&t, &random_hex(), "old@example.com", "/app", now() - 3660 + 900, 1); // made 61 minutes ago
        magic_row(&t, &random_hex(), "recent@example.com", "/app", now() - 3540 + 900, 1); // made 59 minutes ago
    }
    assert_eq!(ask_link(&t, "old@example.com", None).await.status, StatusCode::OK);
    assert_eq!(ask_link(&t, "recent@example.com", None).await.location(), TOO_MANY);
}

// ------------------------------------------------------------------ cross-site protection

#[tokio::test]
async fn email_form_posted_from_another_site_is_refused() {
    let t = TestApp::new();
    for o in ["https://evil.example", "http://localhost.evil.example", "http://127.0.0.1.evil.example", "null", "https://localhost:8088"] {
        let r = t.post_form("/auth/email", "email=ada%40example.com", None, Some(o)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "Origin {o}");
    }
    assert_eq!(t.count("SELECT count(*) FROM magic"), 0);
}

#[tokio::test]
async fn email_form_from_our_own_pages_is_accepted() {
    let t = TestApp::new();
    for (i, o) in [Some(BASE), Some("http://127.0.0.1:8088"), Some("http://localhost:3000"), None].into_iter().enumerate() {
        let r = t.post_form("/auth/email", &format!("email=u{i}%40example.com"), None, o).await;
        assert_eq!(r.status, StatusCode::OK, "Origin {o:?}");
    }
}

#[tokio::test]
async fn unreadable_origin_header_is_refused_not_ignored() {
    let t = TestApp::new();
    let req = Request::post("/auth/email").header("content-type", "application/x-www-form-urlencoded")
        .header("origin", HeaderValue::from_bytes("https://évil.example".as_bytes()).unwrap())
        .body(Body::from("email=ada%40example.com")).unwrap();
    assert_eq!(send_raw(&t, req).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.count("SELECT count(*) FROM magic"), 0);
}

// ------------------------------------------------------------------ sessions

#[tokio::test]
async fn valid_session_reaches_the_app() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.com");
    let r = t.get("/app", Some(&c)).await;
    let view = workspaces_of(t.db(), uid).remove(0).2;
    assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, format!("/app/w/{view}/start")));
    assert!(signed_in_with(&t, &session_row(&t, uid, now() + 60)).await, "a session written by hand works too");
}

#[tokio::test]
async fn expired_session_is_sent_to_sign_in_with_the_page_to_return_to() {
    let t = TestApp::new();
    let (uid, _) = t.user("ada@example.com");
    let c = session_row(&t, uid, now() - 1);
    let r = t.get("/app", Some(&c)).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/signin?next=/app"));
    let r = t.get("/app/w/abc/agents?x=1&y=2", Some(&c)).await;
    assert_eq!(r.location(), "/signin?next=/app/w/abc/agents%3Fx%3D1%26y%3D2");
}

#[tokio::test]
async fn garbage_session_cookies_are_sent_to_sign_in() {
    let t = TestApp::new();
    t.user("ada@example.com");
    let unknown = format!("rot8_session={}", "f".repeat(64));
    for c in ["rot8_session=garbage", "rot8_session=", "rot8_session=' OR '1'='1", "other=1", unknown.as_str()] {
        let r = t.get("/app", Some(c)).await;
        assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/signin?next=/app"), "{c}");
    }
    assert_eq!(t.get("/app", None).await.location(), "/signin?next=/app");
}

#[tokio::test]
async fn signout_ends_only_this_session_and_clears_the_cookie() {
    let t = TestApp::new();
    let (uid, c) = t.user("ada@example.com");
    let other = session_row(&t, uid, now() + 3600);
    let r = t.post_form("/signout", "", Some(&c), Some(BASE)).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/"));
    assert_eq!(cookies(&r), ["rot8_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"]);
    assert!(!signed_in_with(&t, &c).await, "the same cookie no longer works");
    assert!(signed_in_with(&t, &other).await, "the user's other device stays signed in");
    assert_eq!(t.count("SELECT count(*) FROM sessions"), 1);
}

#[tokio::test]
async fn signout_posted_from_another_site_is_refused() {
    let t = TestApp::new();
    let (_, c) = t.user("ada@example.com");
    for o in ["https://evil.example", "http://localhost.evil.example"] {
        let r = t.post_form("/signout", "", Some(&c), Some(o)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "Origin {o}");
        assert!(cookies(&r).is_empty());
    }
    assert!(signed_in_with(&t, &c).await, "the session survives");
}

#[tokio::test]
async fn signout_without_a_session_just_clears_the_cookie() {
    let t = TestApp::new();
    let r = t.post_form("/signout", "", None, None).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/"));
    assert_eq!(cookies(&r).len(), 1);
}

// ------------------------------------------------------------------ Google

#[tokio::test]
async fn google_start_without_a_client_explains_itself() {
    let t = TestApp::new();
    let r = t.get("/auth/google?next=/app/w/x", None).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, NO_GOOGLE));
    assert!(cookies(&r).is_empty(), "no OAuth state is started");
    let page = t.get(&r.location(), None).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Google sign-in is not set up on this server."));
}

#[tokio::test]
async fn google_callback_without_a_client_signs_nobody_in() {
    let t = TestApp::new();
    for (q, c) in [("code=abc&state=st4te", Some("rot8_oauth=st4te|%2Fapp")), ("code=abc&state=wrong", Some("rot8_oauth=st4te|%2Fapp")), ("", None)] {
        let r = t.get(&format!("/auth/google/callback?{q}"), c).await;
        assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, NO_GOOGLE), "{q}");
        assert!(cookies(&r).is_empty());
    }
    assert_eq!(t.count("SELECT count(*) FROM users"), 0);
}

// ------------------------------------------------------------------ accounts

#[tokio::test]
async fn first_user_claims_workspaces_without_members_and_the_second_does_not() {
    let t = TestApp::new();
    let ws = |name: &str| {
        let c = t.db().lock().unwrap();
        c.execute("INSERT INTO workspaces (name, upload_key, view, created) VALUES (?1, ?2, ?3, 'then')", params![name, random_hex(), random_hex()]).unwrap();
        c.last_insert_rowid()
    };
    let (old1, old2, owned) = (ws("Before accounts 1"), ws("Before accounts 2"), ws("Someone else's"));
    t.db().lock().unwrap().execute("INSERT INTO members (ws, user_id, role) VALUES (?1, 999, 'owner')", params![owned]).unwrap();

    let first = upsert_user(t.db(), "first@example.com", "", None);
    let mine: Vec<i64> = workspaces_of(t.db(), first).into_iter().map(|w| w.0).collect();
    assert_eq!(mine, [old1, old2]);
    assert_eq!(t.count(&format!("SELECT count(*) FROM members WHERE user_id = {first} AND role = 'owner'")), 2);

    let later = ws("Made later");
    let second = upsert_user(t.db(), "second@example.com", "", None);
    assert!(workspaces_of(t.db(), second).is_empty());
    assert_eq!(t.count(&format!("SELECT count(*) FROM members WHERE ws = {later}")), 0, "nobody claims it");
    assert_eq!(upsert_user(t.db(), "first@example.com", "", None), first);
    assert_eq!(t.count(&format!("SELECT count(*) FROM members WHERE ws = {later}")), 0, "signing in again claims nothing new");
}

#[test]
fn upsert_user_finds_one_account_per_address_and_fills_details_once() {
    let t = TestApp::new();
    let id = upsert_user(t.db(), "  Ada@Example.com ", "", None);
    assert_eq!(upsert_user(t.db(), "ada@example.com", "Ada Lovelace", Some("sub-1")), id);
    assert_eq!(upsert_user(t.db(), "ADA@EXAMPLE.COM", "Someone Else", Some("sub-2")), id);
    let (email, name, sub): (String, String, Option<String>) = t.db().lock().unwrap()
        .query_row("SELECT email, name, google_sub FROM users WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!((email.as_str(), name.as_str(), sub.as_deref()), ("ada@example.com", "Ada Lovelace", Some("sub-2")));
    assert_eq!(t.count("SELECT count(*) FROM users"), 1);
    assert_ne!(upsert_user(t.db(), "grace@example.com", "", None), id);
}

// ------------------------------------------------------------------ device flow (rot8 login)

#[tokio::test]
async fn device_start_returns_codes_and_a_verify_link() {
    let t = TestApp::new();
    let r = t.post_json("/api/device/start", &serde_json::json!({"name": "build-01"}), None).await;
    assert_eq!(r.status, StatusCode::OK);
    let j = r.json();
    let (code, uc) = (j["device_code"].as_str().unwrap(), j["user_code"].as_str().unwrap());
    assert!(code.len() == 64 && code.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(uc.len() == 9 && &uc[4..5] == "-");
    assert_eq!(j["verify_url"], format!("{BASE}/device?code={uc}"));
    assert_eq!((j["interval"].as_i64(), j["expires_in"].as_i64()), (Some(2), Some(900)));
    let (name, status, expires): (String, String, i64) = t.db().lock().unwrap().query_row("SELECT name, status, expires FROM devices WHERE code_hash = ?1",
        params![hash(code)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!((name.as_str(), status.as_str()), ("build-01", "pending"));
    assert!((expires - (now() + 900)).abs() <= 5);
    assert!(!t.db_contains(code), "the device code is stored hashed");
}

#[tokio::test]
async fn device_name_is_cleaned_and_capped() {
    let t = TestApp::new();
    let raw = format!("\u{1b}[31mred\u{7}\n{}", "x".repeat(200));
    let (_, uc) = start_device(&t, &raw).await;
    let name: String = t.db().lock().unwrap().query_row("SELECT name FROM devices WHERE user_code = ?1", params![uc], |r| r.get(0)).unwrap();
    assert_eq!(name, format!("[31mred{}", "x".repeat(73)));
    let r = t.post_json("/api/device/start", &serde_json::json!({}), None).await;
    let uc2 = r.json()["user_code"].as_str().unwrap().to_string();
    let name2: String = t.db().lock().unwrap().query_row("SELECT name FROM devices WHERE user_code = ?1", params![uc2], |r| r.get(0)).unwrap();
    assert_eq!(name2, "", "a nameless agent is allowed");
}

#[tokio::test]
async fn approved_device_gets_its_key_exactly_once_and_only_as_a_hash() {
    let t = TestApp::new();
    let (code, uc) = start_device(&t, "build-01").await;
    assert_eq!(poll_device(&t, &code).await, serde_json::json!({"status": "pending"}));
    let (uid, c) = t.user("ada@example.com");
    let (ws_id, _, view) = t.workspace(uid, "Ada's lab");

    let page = t.get(&format!("/device?code={}", uc.to_lowercase()), Some(&c)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("<h1>Connect this agent?</h1>") && page.body.contains("<b style=\"color:var(--ink)\">build-01</b>"));
    assert!(page.body.contains(&format!(r#"<input type="hidden" name="code" value="{uc}">"#)), "the code is shown upper-case");
    assert!(page.body.contains(&format!(r#"<input type="hidden" name="ws" value="{view}">"#)) && page.body.contains("Signed in as ada@example.com"));

    let r = decide_device(&t, &c, &uc, Some(&view), "approve", Some(BASE)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("<h1>Connected</h1>") && r.body.contains(&format!(r#"href="/app/w/{view}/start""#)));

    let j = poll_device(&t, &code).await;
    assert_eq!((j["status"].as_str(), j["workspace"].as_str()), (Some("approved"), Some("Ada's lab")));
    let key = j["key"].as_str().unwrap().to_string();
    assert!(key.starts_with("r8k_") && key.len() == 36 && key[4..].bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(poll_device(&t, &code).await, serde_json::json!({"status": "expired"}), "the key is handed out once");

    let (kws, label): (i64, String) = t.db().lock().unwrap().query_row("SELECT ws, label FROM keys WHERE key_hash = ?1", params![hash(&key)], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((kws, label.as_str()), (ws_id, "build-01"));
    assert_eq!(t.count("SELECT count(*) FROM keys"), 1);
    assert_eq!(device_status(&t, &uc), "delivered");
    assert!(!t.db_contains(&key), "the raw key is nowhere in the database once delivered");
    assert!(!t.db_contains(&key[4..]));
}

#[tokio::test]
async fn approved_key_is_kept_in_plain_text_only_until_the_agent_collects_it() {
    let t = TestApp::new();
    let (code, uc) = start_device(&t, "ci").await;
    let (uid, c) = t.user("ada@example.com");
    let (_, _, view) = t.workspace(uid, "Lab");
    decide_device(&t, &c, &uc, Some(&view), "approve", None).await;
    let held: String = t.db().lock().unwrap().query_row("SELECT key FROM devices WHERE user_code = ?1", params![uc], |r| r.get(0)).unwrap();
    assert!(t.db_contains(&held), "db_contains finds a key that is there");
    let key = poll_device(&t, &code).await["key"].as_str().unwrap().to_string();
    assert_eq!(key, held);
    assert!(!t.db_contains(&key));
}

#[tokio::test]
async fn device_key_authorizes_uploads_until_it_is_revoked() {
    let t = TestApp::new();
    let (code, uc) = start_device(&t, "build-01").await;
    let (uid, c) = t.user("ada@example.com");
    let (ws_id, _, view) = t.workspace(uid, "Ada's lab");
    decide_device(&t, &c, &uc, Some(&view), "approve", Some(BASE)).await;
    let key = poll_device(&t, &code).await["key"].as_str().unwrap().to_string();

    let up = t.post_json("/api/upload", &report(), Some(&key)).await;
    assert_eq!(up.status, StatusCode::OK);
    assert_eq!(up.json(), serde_json::json!({"ok": true, "dashboard": format!("/app/w/{view}")}));
    assert_eq!(t.count(&format!("SELECT count(*) FROM scans WHERE ws = {ws_id}")), 1);
    let last_used: Option<i64> = t.db().lock().unwrap().query_row("SELECT last_used FROM keys WHERE key_hash = ?1", params![hash(&key)], |r| r.get(0)).unwrap();
    assert!(last_used.is_some_and(|u| (u - now()).abs() <= 5));
    let bearer = format!("Bearer {key}");
    let who = t.send(Method::GET, "/api/workspace", &[("authorization", bearer.as_str())], vec![]).await;
    assert_eq!(who.json(), serde_json::json!({"name": "Ada's lab", "dashboard": format!("/app/w/{view}")}));

    let id = &hash(&key)[..12];
    let agents = t.get(&format!("/app/w/{view}/agents"), Some(&c)).await;
    assert!(agents.body.contains(&format!(r#"name="id" value="{id}""#)) && agents.body.contains("<b>build-01</b>") && agents.body.contains("last used just now"));
    let r = t.post_form(&format!("/app/w/{view}/agents/revoke"), &format!("id={id}"), Some(&c), Some(BASE)).await;
    assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, format!("/app/w/{view}/agents")));

    let up = t.post_json("/api/upload", &report(), Some(&key)).await;
    assert_eq!(up.status, StatusCode::UNAUTHORIZED);
    assert_eq!(up.json(), serde_json::json!({"error": "unknown upload key"}));
    assert_eq!(t.count("SELECT count(*) FROM keys"), 0);
    assert_eq!(t.count("SELECT count(*) FROM scans"), 1);
}

#[tokio::test]
async fn denied_device_never_gets_a_key() {
    let t = TestApp::new();
    let (code, uc) = start_device(&t, "stranger").await;
    let (uid, c) = t.user("ada@example.com");
    let (_, _, view) = t.workspace(uid, "Lab");
    let r = decide_device(&t, &c, &uc, Some(&view), "deny", Some(BASE)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("<h1>Not connected</h1>"));
    assert_eq!(poll_device(&t, &code).await, serde_json::json!({"status": "denied"}));
    let r = decide_device(&t, &c, &uc, Some(&view), "approve", Some(BASE)).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/device"), "a denied code cannot be approved later");
    assert_eq!(poll_device(&t, &code).await, serde_json::json!({"status": "denied"}));
    assert_eq!(t.count("SELECT count(*) FROM keys"), 0);
}

#[tokio::test]
async fn unknown_device_code_polls_as_expired() {
    let t = TestApp::new();
    let unknown = random_hex();
    for c in ["nope", "", unknown.as_str()] {
        assert_eq!(poll_device(&t, c).await, serde_json::json!({"status": "expired"}), "{c:?}");
    }
}

#[tokio::test]
async fn expired_device_code_cannot_be_approved() {
    let t = TestApp::new();
    let code = random_hex();
    t.db().lock().unwrap().execute("INSERT INTO devices (code_hash, user_code, name, expires) VALUES (?1, 'BCDF-GHJK', 'old', ?2)", params![hash(&code), now() - 1]).unwrap();
    assert_eq!(poll_device(&t, &code).await, serde_json::json!({"status": "expired"}));
    let (uid, c) = t.user("ada@example.com");
    let (_, _, view) = t.workspace(uid, "Lab");
    let page = t.get("/device?code=BCDF-GHJK", Some(&c)).await;
    assert!(page.body.contains("<h1>Enter the code from your terminal</h1>") && !page.body.contains("Connect this agent?"));
    let r = decide_device(&t, &c, "BCDF-GHJK", Some(&view), "approve", None).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/device"));
    assert_eq!(t.count("SELECT count(*) FROM keys"), 0);
    assert_eq!(device_status(&t, "BCDF-GHJK"), "pending");
}

#[tokio::test]
async fn a_device_code_cannot_be_approved_twice() {
    let t = TestApp::new();
    let (code, uc) = start_device(&t, "build-01").await;
    let (uid, c) = t.user("ada@example.com");
    let (_, _, view) = t.workspace(uid, "Lab");
    assert_eq!(decide_device(&t, &c, &uc, Some(&view), "approve", None).await.status, StatusCode::OK);
    let r = decide_device(&t, &c, &uc, Some(&view), "approve", None).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/device"));
    assert_eq!(t.count("SELECT count(*) FROM keys"), 1);
    assert_eq!(poll_device(&t, &code).await["status"], "approved");
}

#[tokio::test]
async fn device_approval_needs_a_workspace_the_user_belongs_to() {
    let t = TestApp::new();
    let (code, uc) = start_device(&t, "build-01").await;
    let (a, _) = t.user("ada@example.com");
    let (_, _, a_view) = t.workspace(a, "Ada's lab");
    let (b, b_cookie) = t.user("mallory@example.org");
    t.workspace(b, "Mallory's lab");
    for ws in [Some(a_view.as_str()), None, Some("0000"), Some("")] {
        let r = decide_device(&t, &b_cookie, &uc, ws, "approve", Some(BASE)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "ws={ws:?}");
    }
    assert_eq!(t.count("SELECT count(*) FROM keys"), 0);
    assert_eq!(poll_device(&t, &code).await, serde_json::json!({"status": "pending"}));
}

#[tokio::test]
async fn device_approval_posted_from_another_site_is_refused() {
    let t = TestApp::new();
    let (code, uc) = start_device(&t, "build-01").await;
    let (uid, c) = t.user("ada@example.com");
    let (_, _, view) = t.workspace(uid, "Lab");
    for (decision, o) in [("approve", "https://evil.example"), ("approve", "http://localhost.evil.example"), ("deny", "https://evil.example")] {
        let r = decide_device(&t, &c, &uc, Some(&view), decision, Some(o)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{decision} from {o}");
    }
    assert_eq!(poll_device(&t, &code).await, serde_json::json!({"status": "pending"}));
    assert_eq!(t.count("SELECT count(*) FROM keys"), 0);
}

#[tokio::test]
async fn device_pages_need_a_signed_in_user() {
    let t = TestApp::new();
    let r = t.get("/device?code=BCDF-GHJK", None).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/signin?next=/device%3Fcode%3DBCDF-GHJK"));
    let r = t.post_form("/device", "code=BCDF-GHJK&decision=approve", None, None).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/signin?next=/device"));
}

#[tokio::test]
async fn device_page_offers_a_choice_of_workspaces_and_binds_the_key_to_the_one_picked() {
    let t = TestApp::new();
    let (code, uc) = start_device(&t, "build-01").await;
    let (uid, c) = t.user("ada@example.com");
    t.workspace(uid, "First <lab>");
    let (second, _, second_view) = t.workspace(uid, "Second lab");
    let page = t.get(&format!("/device?code={uc}"), Some(&c)).await;
    assert!(page.body.contains(r#"<select id="ws" name="ws""#));
    assert!(page.body.contains(">First &lt;lab&gt;</option>") && page.body.contains(&format!(r#"<option value="{second_view}">Second lab</option>"#)));
    decide_device(&t, &c, &uc, Some(&second_view), "approve", None).await;
    let j = poll_device(&t, &code).await;
    assert_eq!(j["workspace"], "Second lab");
    assert_eq!(t.count(&format!("SELECT count(*) FROM keys WHERE ws = {second}")), 1);
}

#[tokio::test]
async fn device_page_escapes_the_agent_name_and_the_code() {
    let t = TestApp::new();
    let (_, uc) = start_device(&t, "<img src=x onerror=alert(1)>").await;
    let (uid, c) = t.user("ada@example.com");
    t.workspace(uid, "Lab");
    let page = t.get(&format!("/device?code={uc}"), Some(&c)).await;
    assert!(page.body.contains("&lt;img src=x onerror=alert(1)&gt;") && !page.body.contains("<img src=x"));
    let page = t.get("/device?code=%22%3E%3Cscript%3E", Some(&c)).await;
    assert!(page.body.contains("<h1>Enter the code from your terminal</h1>"));
    assert!(!page.body.to_lowercase().contains("<script>"), "an unknown code is never echoed raw");
}

// ------------------------------------------------------------------ Google and the email service, faked on loopback
// The real sign-in code runs end to end; only Google's token and userinfo endpoints and the email
// service are stand-ins on 127.0.0.1, injected through Config. Nothing leaves this machine.

#[derive(Clone, Default)]
struct FakeState {
    /// (endpoint, Authorization header, body) of every call, in order
    calls: Arc<std::sync::Mutex<Vec<(String, String, String)>>>,
    /// what the userinfo endpoint answers
    info: Arc<std::sync::Mutex<serde_json::Value>>,
}

struct Fake {
    base: String,
    st: FakeState,
}

async fn fake() -> Fake {
    use axum::extract::State as S;
    use axum::routing::{get, post};
    let st = FakeState::default();
    let auth = |h: &axum::http::HeaderMap| h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let app = axum::Router::new()
        .route("/token", post(move |S(s): S<FakeState>, h: axum::http::HeaderMap, body: String| async move {
            s.calls.lock().unwrap().push(("token".into(), auth(&h), body));
            axum::Json(serde_json::json!({"access_token": "fake-access", "token_type": "Bearer"}))
        }))
        .route("/userinfo", get(move |S(s): S<FakeState>, h: axum::http::HeaderMap| async move {
            s.calls.lock().unwrap().push(("userinfo".into(), auth(&h), String::new()));
            axum::Json(s.info.lock().unwrap().clone())
        }))
        .route("/emails", post(move |S(s): S<FakeState>, h: axum::http::HeaderMap, body: String| async move {
            s.calls.lock().unwrap().push(("emails".into(), auth(&h), body));
            axum::Json(serde_json::json!({"id": "fake-email"}))
        }))
        .with_state(st.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    Fake { base, st }
}

impl Fake {
    fn calls(&self) -> Vec<(String, String, String)> { self.st.calls.lock().unwrap().clone() }
    fn answer(&self, info: serde_json::Value) { *self.st.info.lock().unwrap() = info; }
}

fn google_config(f: &Fake) -> Config {
    let mut c = crate::testkit::test_config();
    c.google = Some(("test-client".into(), "test-secret".into()));
    c.google_token_url = format!("{}/token", f.base);
    c.google_userinfo_url = format!("{}/userinfo", f.base);
    c
}

fn mail_config(f: &Fake) -> Config {
    let mut c = crate::testkit::test_config();
    c.mail = Some(Mail { key: "test-mail-key".into(), from: "Rot8 <signin@example.com>".into() });
    c.resend_url = format!("{}/emails", f.base);
    c
}

/// The `name=value` of the OAuth state cookie that /auth/google sets.
fn oauth_cookie_of(r: &Resp) -> String {
    cookies(r).into_iter().find(|c| c.starts_with("rot8_oauth=")).expect("an OAuth state cookie").split(';').next().unwrap().to_string()
}

/// Starts Google sign-in, then returns from Google with `code` and the state it was sent: the callback's response.
async fn google_round_trip(t: &TestApp, next: &str, code: &str) -> Resp {
    let start = t.get(&format!("/auth/google?next={}", urlenc(next)), None).await;
    let loc = start.location();
    assert!(loc.starts_with("https://accounts.google.com/"), "sent to Google's consent page, not {loc}");
    let state = reqwest::Url::parse(&loc).unwrap().query_pairs().find(|(k, _)| k == "state").expect("a state").1.to_string();
    t.get(&format!("/auth/google/callback?code={code}&state={state}"), Some(&oauth_cookie_of(&start))).await
}

#[tokio::test]
async fn google_sign_in_with_a_verified_email_creates_the_user_and_a_hashed_session() {
    let f = fake().await;
    f.answer(serde_json::json!({"sub": "g-123", "email": "Ada@Example.com", "email_verified": true, "name": "Ada"}));
    let t = TestApp::with_config(google_config(&f));
    let r = google_round_trip(&t, "/app", "code-1").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/app");
    let cookie = request_cookie(&r);
    assert!(signed_in_with(&t, &cookie).await);
    let (email, sub, name): (String, String, String) = t.db().lock().unwrap()
        .query_row("SELECT email, google_sub, name FROM users", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
    assert_eq!((email.as_str(), sub.as_str(), name.as_str()), ("ada@example.com", "g-123", "Ada"));

    let calls = f.calls();
    assert_eq!(calls.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(), ["token", "userinfo"], "one token exchange, then userinfo");
    let token_body = &calls[0].2;
    for part in ["code=code-1", "client_id=test-client", "client_secret=test-secret", "grant_type=authorization_code",
        "redirect_uri=http%3A%2F%2Flocalhost%3A8088%2Fauth%2Fgoogle%2Fcallback"] {
        assert!(token_body.split('&').any(|kv| kv == part), "{part} in {token_body}");
    }
    assert_eq!(calls[1].1, "Bearer fake-access", "userinfo is read with the access token Google returned");
    assert!(!t.db_contains(cookie.trim_start_matches("rot8_session=")), "the session is stored only as its hash");
}

#[tokio::test]
async fn google_sign_in_without_a_verified_email_is_refused() {
    for info in [
        serde_json::json!({"sub": "g-1", "email": "x@example.com", "email_verified": false}),
        serde_json::json!({"sub": "g-1", "email": "x@example.com"}),
        serde_json::json!({"sub": "g-1", "email": "x@example.com", "email_verified": "true"}),
        serde_json::json!({"sub": "g-1", "email": "", "email_verified": true}),
        serde_json::json!({}),
    ] {
        let f = fake().await;
        f.answer(info.clone());
        let t = TestApp::with_config(google_config(&f));
        let r = google_round_trip(&t, "/app", "c").await;
        assert!(r.location().starts_with("/signin?error="), "{info}: went to {}", r.location());
        assert!(cookies(&r).iter().all(|c| !c.starts_with("rot8_session=")), "{info}: no session");
        assert_eq!(t.count("SELECT count(*) FROM users"), 0, "{info}: no user");
    }
}

#[tokio::test]
async fn google_callback_with_a_missing_or_forged_state_never_calls_google() {
    let f = fake().await;
    f.answer(serde_json::json!({"sub": "g-1", "email": "x@example.com", "email_verified": true}));
    let t = TestApp::with_config(google_config(&f));
    let oauth = oauth_cookie_of(&t.get("/auth/google", None).await);
    for q in ["code=c&state=forged", "code=c", "state=forged", ""] {
        let r = t.get(&format!("/auth/google/callback?{q}"), Some(&oauth)).await;
        assert!(r.location().starts_with("/signin?error="), "{q:?} went to {}", r.location());
    }
    let r = t.get("/auth/google/callback?code=c&state=anything", None).await;
    assert!(r.location().starts_with("/signin?error="), "no state cookie at all");
    assert!(f.calls().is_empty(), "Google is never asked for a token without a matching state");
    assert_eq!(t.count("SELECT count(*) FROM users"), 0);
}

#[tokio::test]
async fn google_sign_in_links_to_the_existing_email_account_and_keeps_next() {
    let f = fake().await;
    f.answer(serde_json::json!({"sub": "g-77", "email": "lin@example.com", "email_verified": true, "name": "Lin"}));
    let t = TestApp::with_config(google_config(&f));
    let (uid, _) = t.user("lin@example.com");
    let r = google_round_trip(&t, "/app/w/abc/locks", "c").await;
    assert_eq!(r.location(), "/app/w/abc/locks");
    assert!(signed_in_with(&t, &request_cookie(&r)).await);
    assert_eq!(t.count("SELECT count(*) FROM users"), 1, "the same account, not a second one");
    let sub: String = t.db().lock().unwrap().query_row("SELECT google_sub FROM users WHERE id = ?1", params![uid], |r| r.get(0)).unwrap();
    assert_eq!(sub, "g-77");
}

#[tokio::test]
async fn email_sign_in_sends_the_link_through_the_mail_service_and_stores_only_hashes() {
    let f = fake().await;
    let t = TestApp::with_config(mail_config(&f));
    let r = ask_link(&t, "Grace@Example.com", Some("/app/w/xyz")).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Check your email"));
    assert!(!r.body.contains("/auth/email/verify?token="), "once emailed, the link is not shown on the page");

    let calls = f.calls();
    assert_eq!(calls.len(), 1);
    let (endpoint, auth, body) = calls[0].clone();
    assert_eq!((endpoint.as_str(), auth.as_str()), ("emails", "Bearer test-mail-key"));
    let mail: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(mail["to"], serde_json::json!(["grace@example.com"]));
    assert_eq!(mail["from"], "Rot8 <signin@example.com>");
    let text = mail["text"].as_str().unwrap();
    let tok = link_token(text);
    assert_eq!(tok.len(), 64);
    assert!(text.contains(&format!("{BASE}/auth/email/verify?token={tok}")));
    assert!(mail["html"].as_str().unwrap().contains(&tok), "the HTML part carries the same link");
    assert!(!t.db_contains(&tok), "the link token is stored only as its hash");

    let v = t.get(&format!("/auth/email/verify?token={tok}"), None).await;
    assert_eq!(v.location(), "/app/w/xyz");
    let cookie = request_cookie(&v);
    assert!(signed_in_with(&t, &cookie).await);
    assert!(!t.db_contains(cookie.trim_start_matches("rot8_session=")), "the session is stored only as its hash");
}
