//! Accounts for the hosted dashboard: sign in with Google or with a link sent by email, sessions
//! in an HttpOnly cookie, workspace membership, and the device flow that connects an agent
//! (`rot8 login`) without copying keys.
//!
//! Configuration (environment of `rot8 serve`, read once into a `Config` by `server::run`):
//!   ROT8_BASE_URL               public address, e.g. https://rot8.ini8labs.tech (links in emails, OAuth redirect)
//!   ROT8_GOOGLE_CLIENT_ID/SECRET Google OAuth client (the Google button shows only when set)
//!   ROT8_RESEND_KEY, ROT8_MAIL_FROM  sends sign-in emails through Resend; without them, on a local
//!                               address the sign-in link is shown on the page (development only)
use crate::dash::Db;
use crate::report::{esc, logo, CSS};
use axum::extract::{FromRef, FromRequestParts, Query, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Form, Json};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION_DAYS: i64 = 30;

pub fn now() -> i64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0) }
fn token() -> String { hex::encode(rand::random::<[u8; 32]>()) }
pub fn hash(t: &str) -> String { hex::encode(Sha256::digest(t.as_bytes())) }

/// Whether a stored secret is already a `hash` (64 lowercase hex digits), not the secret itself.
pub fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const GOOGLE_USERINFO_URL: &str = "https://openidconnect.googleapis.com/v1/userinfo";
pub const RESEND_URL: &str = "https://api.resend.com/emails";

/// The sign-in email service (Resend): API key and sender address.
#[derive(Clone, Debug)]
pub struct Mail {
    pub key: String,
    pub from: String,
}

/// Everything the web app reads from its environment, read once when `rot8 serve` starts
/// (`Config::from_env`), so handlers and tests never look at environment variables.
#[derive(Clone, Debug)]
pub struct Config {
    /// Public address without a trailing slash: links in emails, the OAuth redirect, the install files.
    pub base_url: String,
    /// Google OAuth client (id, secret); the Google button shows only when set.
    pub google: Option<(String, String)>,
    pub google_token_url: String,
    pub google_userinfo_url: String,
    /// Sends sign-in emails; without it, a local address shows the link on the page.
    pub mail: Option<Mail>,
    pub resend_url: String,
    /// The client for Google and the email service.
    pub http: reqwest::Client,
}

impl Config {
    /// The configuration from the environment of `rot8 serve`.
    pub fn from_env() -> Config {
        Config::from_vars(|k| std::env::var(k).ok())
    }

    /// The configuration from named settings (`var` gives a variable's value, if set). Empty values
    /// count as unset; the base URL defaults to http://localhost:8088.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Config {
        let get = |k: &str| var(k).filter(|v| !v.is_empty());
        let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15)).build().unwrap_or_default();
        Config {
            base_url: get("ROT8_BASE_URL").unwrap_or_else(|| "http://localhost:8088".into()).trim_end_matches('/').to_string(),
            google: get("ROT8_GOOGLE_CLIENT_ID").zip(get("ROT8_GOOGLE_CLIENT_SECRET")),
            google_token_url: GOOGLE_TOKEN_URL.into(),
            google_userinfo_url: GOOGLE_USERINFO_URL.into(),
            mail: get("ROT8_RESEND_KEY").zip(get("ROT8_MAIL_FROM")).map(|(key, from)| Mail { key, from }),
            resend_url: RESEND_URL.into(),
            http,
        }
    }

    /// Cookies get the Secure flag when the public address is https.
    fn secure(&self) -> bool { self.base_url.starts_with("https://") }
    /// A local address (development): the sign-in link may be shown on the page.
    fn is_local(&self) -> bool { local_url(&self.base_url) }
}

impl FromRef<crate::live::DashState> for std::sync::Arc<Config> {
    fn from_ref(s: &crate::live::DashState) -> Self { s.config.clone() }
}

/// An http(s) address on this machine: the host is exactly localhost or 127.0.0.1 (any port).
/// A prefix test would also match http://localhost.example.com.
fn local_url(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("http://").or_else(|| u.strip_prefix("https://")) else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = match authority.rsplit_once(':') { Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h, _ => authority };
    host == "localhost" || host == "127.0.0.1"
}

pub fn migrate(db: &Db) -> anyhow::Result<()> {
    db.lock().unwrap().execute_batch(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL DEFAULT '', google_sub TEXT, created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS magic (token_hash TEXT PRIMARY KEY, email TEXT NOT NULL, next TEXT NOT NULL DEFAULT '', expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS members (ws INTEGER NOT NULL, user_id INTEGER NOT NULL, role TEXT NOT NULL DEFAULT 'owner', PRIMARY KEY (ws, user_id));
         CREATE TABLE IF NOT EXISTS keys (key_hash TEXT PRIMARY KEY, ws INTEGER NOT NULL, label TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, last_used INTEGER);
         CREATE TABLE IF NOT EXISTS devices (code_hash TEXT PRIMARY KEY, user_code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, expires INTEGER NOT NULL,
             status TEXT NOT NULL DEFAULT 'pending', ws INTEGER, key TEXT);",
    )?;
    Ok(())
}

#[derive(Clone, Debug)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub name: String,
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(&format!("{name}=")).map(String::from))
}

pub fn user_from(db: &Db, headers: &HeaderMap) -> Option<User> {
    let t = cookie(headers, "rot8_session")?;
    db.lock().unwrap().query_row("SELECT u.id, u.email, u.name FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?1 AND s.expires > ?2",
        params![hash(&t), now()], |r| Ok(User { id: r.get(0)?, email: r.get(1)?, name: r.get(2)? })).optional().ok().flatten()
}

/// Pages that need a signed-in user take a `User`; without a session they redirect to /signin.
impl<S> FromRequestParts<S> for User where Db: FromRef<S>, S: Send + Sync {
    type Rejection = Response;
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let db = Db::from_ref(state);
        user_from(&db, &parts.headers).ok_or_else(|| {
            let next = parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
            Redirect::to(&format!("/signin?next={}", urlenc(&next))).into_response()
        })
    }
}

fn form_enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn urlenc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~/".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Only same-site relative paths are allowed as post-sign-in destinations, in visible ASCII only:
/// browsers drop tabs and newlines from a Location, so "/\t/evil.example" would turn into
/// "//evil.example", and other bytes cannot go in a Location header at all (the redirect would fail).
fn safe_next(n: &str) -> String {
    if n.starts_with('/') && !n.starts_with("//") && !n.contains('\\') && n.bytes().all(|b| (0x20..0x7f).contains(&b)) { n.to_string() } else { "/app".into() }
}

/// POSTs must come from our own pages (the session cookie is also SameSite=Lax). No Origin header
/// (not a browser form) passes; an Origin that cannot be read does not.
pub(crate) fn same_origin(cfg: &Config, headers: &HeaderMap) -> bool {
    match headers.get(header::ORIGIN) {
        None => true,
        Some(o) => o.to_str().is_ok_and(|o| origin_ok(o, &cfg.base_url)),
    }
}

/// An Origin is ours: exactly the public address, or, when that address is local, any http page on this machine.
fn origin_ok(origin: &str, base: &str) -> bool {
    origin == base || (local_url(base) && origin.starts_with("http://") && local_url(origin))
}

pub(crate) fn session_cookie(user_id: i64, db: &Db, cfg: &Config) -> String {
    let t = token();
    db.lock().unwrap().execute("INSERT INTO sessions (token_hash, user_id, expires) VALUES (?1, ?2, ?3)", params![hash(&t), user_id, now() + SESSION_DAYS * 86400]).ok();
    session_cookie_header(&t, cfg.secure())
}

fn session_cookie_header(t: &str, secure: bool) -> String {
    format!("rot8_session={t}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}", SESSION_DAYS * 86400, if secure { "; Secure" } else { "" })
}

/// Finds or creates the user. The very first user also takes over workspaces created before accounts existed.
pub(crate) fn upsert_user(db: &Db, email: &str, name: &str, google_sub: Option<&str>) -> i64 {
    let email = email.trim().to_lowercase();
    let c = db.lock().unwrap();
    if let Ok(id) = c.query_row("SELECT id FROM users WHERE email = ?1", params![email], |r| r.get::<_, i64>(0)) {
        if let Some(sub) = google_sub { c.execute("UPDATE users SET google_sub = ?1 WHERE id = ?2", params![sub, id]).ok(); }
        if !name.is_empty() { c.execute("UPDATE users SET name = ?1 WHERE id = ?2 AND name = ''", params![name, id]).ok(); }
        return id;
    }
    c.execute("INSERT INTO users (email, name, google_sub, created) VALUES (?1, ?2, ?3, ?4)", params![email, name, google_sub, now()]).ok();
    let id = c.last_insert_rowid();
    let first: i64 = c.query_row("SELECT count(*) FROM users", [], |r| r.get(0)).unwrap_or(0);
    if first == 1 {
        c.execute("INSERT OR IGNORE INTO members (ws, user_id, role) SELECT id, ?1, 'owner' FROM workspaces WHERE id NOT IN (SELECT ws FROM members)", params![id]).ok();
    }
    id
}

fn signed_in(db: &Db, cfg: &Config, user_id: i64, next: &str) -> Response {
    ([(header::SET_COOKIE, session_cookie(user_id, db, cfg))], Redirect::to(&safe_next(next))).into_response()
}

// ------------------------------------------------------------------ pages
const AUTH_CSS: &str = r#"
.auth{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:32px 16px;background:var(--ground)}
.box{width:100%;max-width:420px;background:#fff;border:1px solid var(--line);border-radius:22px;padding:36px 34px;box-shadow:0 20px 60px rgba(10,16,51,.08)}
.box h1{font-size:28px;margin:26px 0 6px}.box p{color:var(--body);font-size:14.5px;line-height:1.55;margin:0}
.gbtn{display:flex;align-items:center;justify-content:center;gap:10px;width:100%;height:48px;border-radius:12px;border:1px solid var(--line);background:#fff;color:var(--ink);font:600 15px Inter,sans-serif;margin-top:24px;cursor:pointer}
.or{display:flex;align-items:center;gap:12px;margin:22px 0;color:var(--muted);font-size:12.5px}.or:before,.or:after{content:"";flex:1;height:1px;background:var(--line)}
.box label{display:block;font-size:13px;font-weight:600;color:var(--ink);margin-bottom:6px}
.box input{width:100%;height:48px;border-radius:12px;border:1px solid var(--line);padding:0 14px;font:15px Inter,sans-serif}
.pbtn{width:100%;height:48px;border-radius:12px;border:0;background:var(--blue);color:#fff;font:600 15px Inter,sans-serif;margin-top:12px;cursor:pointer}
.fine{font-size:12.5px;color:var(--muted);margin-top:20px;line-height:1.5}
.devlink{margin-top:16px;padding:12px 14px;border-radius:12px;background:#fffaeb;color:#b54708;font-size:13px;word-break:break-all}
"#;

fn auth_page(title: &str, inner: &str) -> Html<String> {
    Html(format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{t} · Rot8</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Inter+Tight:wght@600&display=swap">
<style>{CSS}{AUTH_CSS}</style></head><body><main class="auth"><div class="box"><a href="/" aria-label="Rot8 home">{logo}</a>{inner}</div></main></body></html>"#, t = esc(title), logo = logo(28)))
}

#[derive(Deserialize)]
pub struct Next {
    next: Option<String>,
    error: Option<String>,
}

pub async fn signin(State(db): State<Db>, State(cfg): State<Arc<Config>>, headers: HeaderMap, Query(q): Query<Next>) -> Response {
    let next = safe_next(q.next.as_deref().unwrap_or("/app"));
    if user_from(&db, &headers).is_some() { return Redirect::to(&next).into_response(); }
    let g = if cfg.google.is_some() {
        format!(r#"<a class="gbtn" href="/auth/google?next={}">{}Continue with Google</a><div class="or">or</div>"#, urlenc(&next), crate::ui::brand("google", 18, ""))
    } else { r#"<div style="height:22px"></div>"#.into() };
    let err = q.error.map(|e| format!(r#"<div class="devlink" style="background:#fef3f2;color:#b42318">{}</div>"#, esc(&e))).unwrap_or_default();
    auth_page("Sign in", &format!(r#"<h1>Sign in to Rot8</h1><p>New here? Signing in creates your account and a workspace for your scans.</p>{err}{g}
<form method="post" action="/auth/email"><input type="hidden" name="next" value="{n}"><label for="email">Work email</label>
<input id="email" name="email" type="email" required autocomplete="email" placeholder="you@company.com"><button class="pbtn" type="submit">Email me a sign-in link</button></form>
<p class="fine">Scans stay on your machine until you connect it to this dashboard. Only the inventory is uploaded: never keys, never code.</p>"#, n = esc(&next))).into_response()
}

#[derive(Deserialize)]
pub struct EmailForm {
    email: String,
    next: Option<String>,
}

pub async fn email_start(State(db): State<Db>, State(cfg): State<Arc<Config>>, headers: HeaderMap, Form(f): Form<EmailForm>) -> Response {
    if !same_origin(&cfg, &headers) { return StatusCode::FORBIDDEN.into_response(); }
    let email = f.email.trim().to_lowercase();
    if !(email.contains('@') && email.len() <= 254 && email.split('@').nth(1).map(|d| d.contains('.')).unwrap_or(false)) {
        return Redirect::to("/signin?error=That%20doesn%27t%20look%20like%20an%20email%20address").into_response();
    }
    {
        // at most 5 links per address per hour
        let c = db.lock().unwrap();
        let recent: i64 = c.query_row("SELECT count(*) FROM magic WHERE email = ?1 AND expires > ?2", params![email, now() - 3600 + 900], |r| r.get(0)).unwrap_or(0);
        if recent >= 5 { return Redirect::to("/signin?error=Too%20many%20links%20sent.%20Try%20again%20in%20an%20hour.").into_response(); }
    }
    let t = token();
    let next = safe_next(f.next.as_deref().unwrap_or("/app"));
    db.lock().unwrap().execute("INSERT INTO magic (token_hash, email, next, expires) VALUES (?1, ?2, ?3, ?4)", params![hash(&t), email, next, now() + 900]).ok();
    let link = format!("{}/auth/email/verify?token={t}", cfg.base_url);
    let sent = send_mail(&cfg, &email, &link).await;
    let dev = mail_notice(&sent, cfg.is_local(), &email, &link);
    auth_page("Check your email", &format!(r#"<h1>Check your email</h1><p>We sent a sign-in link to <b style="color:var(--ink)">{e}</b>. It works once and expires in 15 minutes.</p>{dev}
<p class="fine"><a href="/signin">Use a different address</a></p>"#, e = esc(&email))).into_response()
}

/// What the "Check your email" page adds after sending: nothing when the email went out; the link
/// itself only on a local address (development); otherwise why no email will arrive.
fn mail_notice(sent: &anyhow::Result<bool>, local: bool, email: &str, link: &str) -> String {
    match sent {
        Ok(true) => String::new(),
        _ if local => format!(r#"<div class="devlink"><b>Local mode:</b> no email service is configured, so here is the link that would have been sent:<br><a href="{l}">{l}</a></div>"#, l = esc(link)),
        Err(e) => { eprintln!("  sign-in email to {email} failed: {e}"); r#"<div class="devlink" style="background:#fef3f2;color:#b42318">The email could not be sent. Please try again in a minute.</div>"#.into() }
        Ok(false) => r#"<div class="devlink" style="background:#fef3f2;color:#b42318">Email sign-in is not set up on this server yet.</div>"#.into(),
    }
}

/// Sends the sign-in email through Resend. Ok(false) when no email service is configured.
async fn send_mail(cfg: &Config, to: &str, link: &str) -> anyhow::Result<bool> {
    let Some(Mail { key, from }) = &cfg.mail else { return Ok(false) };
    let html = format!(r#"<div style="font-family:Inter,Arial,sans-serif;max-width:480px;margin:0 auto;padding:24px;color:#1d2440">
<h2 style="color:#0a1033;margin:0 0 12px">Sign in to Rot8</h2><p style="font-size:15px;line-height:1.55">Click the button to sign in. The link works once and expires in 15 minutes.</p>
<p><a href="{l}" style="display:inline-block;background:#2563eb;color:#fff;padding:12px 20px;border-radius:10px;text-decoration:none;font-weight:600">Sign in to Rot8</a></p>
<p style="font-size:12.5px;color:#606781">If you did not ask for this, you can ignore this email. Rot8 is an open-source project by INI8 Labs.</p></div>"#, l = esc(link));
    let res = cfg.http.post(&cfg.resend_url).bearer_auth(key)
        .json(&serde_json::json!({"from": from, "to": [to], "subject": "Your Rot8 sign-in link", "html": html, "text": format!("Sign in to Rot8: {link}\n\nThe link works once and expires in 15 minutes.")}))
        .send().await?;
    anyhow::ensure!(res.status().is_success(), "email service answered {}", res.status());
    Ok(true)
}

#[derive(Deserialize)]
pub struct TokenQ {
    token: String,
}

pub async fn email_verify(State(db): State<Db>, State(cfg): State<Arc<Config>>, Query(q): Query<TokenQ>) -> Response {
    // look up and spend the link under one lock, so two clicks at once cannot both sign in
    let row: Option<(String, String)> = {
        let c = db.lock().unwrap();
        let row = c.query_row("SELECT email, next FROM magic WHERE token_hash = ?1 AND used = 0 AND expires > ?2",
            params![hash(&q.token), now()], |r| Ok((r.get(0)?, r.get(1)?))).optional().ok().flatten();
        if row.is_some() { c.execute("UPDATE magic SET used = 1 WHERE token_hash = ?1", params![hash(&q.token)]).ok(); }
        row
    };
    let Some((email, next)) = row else { return Redirect::to("/signin?error=That%20link%20has%20expired%20or%20was%20already%20used.%20Ask%20for%20a%20new%20one.").into_response() };
    let id = upsert_user(&db, &email, "", None);
    signed_in(&db, &cfg, id, &next)
}

// ------------------------------------------------------------------ Google
pub async fn google_start(State(cfg): State<Arc<Config>>, Query(q): Query<Next>) -> Response {
    let Some((client_id, _)) = &cfg.google else { return Redirect::to("/signin?error=Google%20sign-in%20is%20not%20set%20up%20on%20this%20server.").into_response() };
    let state = token();
    let next = safe_next(q.next.as_deref().unwrap_or("/app"));
    ([(header::SET_COOKIE, oauth_cookie(&state, &next, cfg.secure()))], Redirect::to(&google_auth_url(client_id, &cfg.base_url, &state))).into_response()
}

/// Google's consent page for this client, returning to `base`/auth/google/callback with `state`.
fn google_auth_url(client_id: &str, base: &str, state: &str) -> String {
    reqwest::Url::parse_with_params("https://accounts.google.com/o/oauth2/v2/auth", &[
        ("client_id", client_id), ("redirect_uri", &format!("{base}/auth/google/callback")), ("response_type", "code"),
        ("scope", "openid email profile"), ("state", state), ("prompt", "select_account")]).unwrap().to_string()
}

/// The short-lived cookie that carries the OAuth state and where to go after sign-in.
fn oauth_cookie(state: &str, next: &str, secure: bool) -> String {
    format!("rot8_oauth={state}|{}; Path=/auth/google; HttpOnly; SameSite=Lax; Max-Age=600{}", urlenc(next), if secure { "; Secure" } else { "" })
}

/// Checks Google's return against the saved `rot8_oauth` cookie value, before anything is sent to
/// Google: Ok((code, destination)) or the message to show.
fn check_callback(saved: &str, state: Option<&str>, code: Option<&str>) -> Result<(String, String), &'static str> {
    let (saved_state, next) = saved.split_once('|').unwrap_or(("", "/app"));
    let next = safe_next(&String::from_utf8_lossy(&percent_decode(next)));
    if saved_state.is_empty() || state != Some(saved_state) { return Err("Sign-in expired. Please try again."); }
    let Some(code) = code else { return Err("Google did not sign you in.") };
    Ok((code.to_string(), next))
}

#[derive(Deserialize)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
}

pub async fn google_callback(State(db): State<Db>, State(cfg): State<Arc<Config>>, headers: HeaderMap, Query(q): Query<Callback>) -> Response {
    let fail = |m: &str| Redirect::to(&format!("/signin?error={}", urlenc(m))).into_response();
    let Some((client_id, secret)) = &cfg.google else { return fail("Google sign-in is not set up on this server.") };
    let (code, next) = match check_callback(&cookie(&headers, "rot8_oauth").unwrap_or_default(), q.state.as_deref(), q.code.as_deref()) {
        Ok(x) => x,
        Err(m) => return fail(m),
    };
    let c = &cfg.http;
    let form = [("code", code.as_str()), ("client_id", client_id), ("client_secret", secret),
        ("redirect_uri", &format!("{}/auth/google/callback", cfg.base_url)), ("grant_type", "authorization_code")]
        .iter().map(|(k, v)| format!("{k}={}", form_enc(v))).collect::<Vec<_>>().join("&");
    let tok: serde_json::Value = match c.post(&cfg.google_token_url).header("content-type", "application/x-www-form-urlencoded").body(form).send().await {
        Ok(r) => r.json().await.unwrap_or_default(), Err(_) => return fail("Could not reach Google."),
    };
    let Some(access) = tok.get("access_token").and_then(|a| a.as_str()) else { return fail("Google did not sign you in.") };
    let info: serde_json::Value = match c.get(&cfg.google_userinfo_url).bearer_auth(access).send().await {
        Ok(r) => r.json().await.unwrap_or_default(), Err(_) => return fail("Could not reach Google."),
    };
    let email = info.get("email").and_then(|e| e.as_str()).unwrap_or("");
    if email.is_empty() || info.get("email_verified").and_then(|v| v.as_bool()) != Some(true) { return fail("Your Google account has no verified email.") };
    let id = upsert_user(&db, email, info.get("name").and_then(|n| n.as_str()).unwrap_or(""), info.get("sub").and_then(|s| s.as_str()));
    signed_in(&db, &cfg, id, &next)
}

/// Decodes %XX escapes (exactly two hex digits); anything else, such as "%zz" or "%+1", stays as it is.
fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) { out.push((h * 16 + l) as u8); i += 3; continue; }
        out.push(b[i]);
        i += 1;
    }
    out
}

pub async fn signout(State(db): State<Db>, State(cfg): State<Arc<Config>>, headers: HeaderMap) -> Response {
    if !same_origin(&cfg, &headers) { return StatusCode::FORBIDDEN.into_response(); }
    if let Some(t) = cookie(&headers, "rot8_session") { db.lock().unwrap().execute("DELETE FROM sessions WHERE token_hash = ?1", params![hash(&t)]).ok(); }
    ([(header::SET_COOKIE, "rot8_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".to_string())], Redirect::to("/")).into_response()
}

// ------------------------------------------------------------------ connecting an agent (device flow)
fn user_code() -> String {
    const A: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ23456789";
    let r: [u8; 8] = rand::random();
    let s: String = r.iter().map(|b| A[*b as usize % A.len()] as char).collect();
    format!("{}-{}", &s[..4], &s[4..])
}

#[derive(Deserialize)]
pub struct DeviceStart {
    name: Option<String>,
}

/// POST /api/device/start: the agent asks to be connected and shows the user a short code.
pub async fn device_start(State(db): State<Db>, State(cfg): State<Arc<Config>>, Json(d): Json<DeviceStart>) -> Response {
    let (code, uc) = (token(), user_code());
    let name: String = d.name.unwrap_or_default().chars().filter(|c| !c.is_control()).take(80).collect();
    db.lock().unwrap().execute("INSERT INTO devices (code_hash, user_code, name, expires) VALUES (?1, ?2, ?3, ?4)", params![hash(&code), uc, name, now() + 900]).ok();
    Json(serde_json::json!({"device_code": code, "user_code": uc, "verify_url": format!("{}/device?code={uc}", cfg.base_url), "interval": 2, "expires_in": 900})).into_response()
}

#[derive(Deserialize)]
pub struct DevicePoll {
    device_code: String,
}

/// POST /api/device/poll: pending until the user approves in the browser; then the upload key, once.
pub async fn device_poll(State(db): State<Db>, Json(p): Json<DevicePoll>) -> Response {
    let c = db.lock().unwrap();
    let row: Option<(String, Option<String>, Option<i64>, i64)> = c.query_row("SELECT status, key, ws, expires FROM devices WHERE code_hash = ?1", params![hash(&p.device_code)],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional().ok().flatten();
    match row {
        Some((s, Some(key), Some(ws), _)) if s == "approved" => {
            c.execute("UPDATE devices SET status = 'delivered', key = NULL WHERE code_hash = ?1", params![hash(&p.device_code)]).ok();
            let name: String = c.query_row("SELECT name FROM workspaces WHERE id = ?1", params![ws], |r| r.get(0)).unwrap_or_default();
            Json(serde_json::json!({"status": "approved", "key": key, "workspace": name})).into_response()
        }
        Some((s, _, _, exp)) if s == "pending" && exp > now() => Json(serde_json::json!({"status": "pending"})).into_response(),
        Some((s, _, _, _)) if s == "denied" => Json(serde_json::json!({"status": "denied"})).into_response(),
        _ => Json(serde_json::json!({"status": "expired"})).into_response(),
    }
}

#[derive(Deserialize)]
pub struct CodeQ {
    code: Option<String>,
}

/// GET /device: the signed-in user confirms the code shown by the agent and picks a workspace.
pub async fn device_page(State(db): State<Db>, user: User, Query(q): Query<CodeQ>) -> Response {
    let wss = workspaces_of(&db, user.id);
    let code = q.code.unwrap_or_default().to_uppercase();
    let dev: Option<(String, i64)> = db.lock().unwrap().query_row("SELECT name, expires FROM devices WHERE user_code = ?1 AND status = 'pending'", params![code], |r| Ok((r.get(0)?, r.get(1)?))).optional().ok().flatten();
    let opts = wss.iter().map(|(_, n, v)| format!("<option value=\"{}\">{}</option>", esc(v), esc(n))).collect::<String>();
    let body = match dev {
        Some((name, exp)) if exp > now() => format!(r#"<h1>Connect this agent?</h1><p><b style="color:var(--ink)">{dev}</b> wants to send its scans to your workspace. Make sure this code matches the one in your terminal:</p>
<div style="font-family:'JetBrains Mono',monospace;font-size:30px;font-weight:600;letter-spacing:.08em;color:var(--ink);text-align:center;margin:22px 0;padding:16px;border-radius:14px;background:var(--ground)">{code}</div>
<form method="post" action="/device"><input type="hidden" name="code" value="{code}">{pick}<button class="pbtn" name="decision" value="approve" type="submit">Connect</button>
<button class="gbtn" style="margin-top:10px" name="decision" value="deny" type="submit">This isn't me</button></form>
<p class="fine">Signed in as {email}. The agent uploads the inventory only: algorithms, key sizes, hostnames, file paths. Never keys, never code.</p>"#,
            dev = esc(if name.is_empty() { "An agent" } else { &name }), code = esc(&code), email = esc(&user.email),
            pick = if wss.len() > 1 { format!(r#"<label for="ws">Workspace</label><select id="ws" name="ws" style="width:100%;height:46px;border-radius:12px;border:1px solid var(--line);padding:0 12px;font:15px Inter,sans-serif">{opts}</select>"#) }
                   else { wss.first().map(|(_, _, v)| format!(r#"<input type="hidden" name="ws" value="{}">"#, esc(v))).unwrap_or_default() }),
        _ => r#"<h1>Enter the code from your terminal</h1><p>Run <span class="mono">rot8 login</span> on the machine you want to connect, then type the code it shows.</p>
<form method="get" action="/device" style="margin-top:20px"><label for="code">Code</label><input id="code" name="code" placeholder="ABCD-EFGH" required autocomplete="off" style="text-transform:uppercase;font-family:'JetBrains Mono',monospace"><button class="pbtn" type="submit">Continue</button></form>"#.into(),
    };
    auth_page("Connect an agent", &body).into_response()
}

#[derive(Deserialize)]
pub struct DeviceDecision {
    code: String,
    ws: Option<String>,
    decision: String,
}

pub async fn device_decide(State(db): State<Db>, State(cfg): State<Arc<Config>>, user: User, headers: HeaderMap, Form(d): Form<DeviceDecision>) -> Response {
    if !same_origin(&cfg, &headers) { return StatusCode::FORBIDDEN.into_response(); }
    let code = d.code.to_uppercase();
    if d.decision != "approve" {
        db.lock().unwrap().execute("UPDATE devices SET status = 'denied' WHERE user_code = ?1 AND status = 'pending'", params![code]).ok();
        return auth_page("Not connected", "<h1>Not connected</h1><p>The agent was refused. You can close this tab.</p>").into_response();
    }
    let Some((ws_id, _, view)) = workspaces_of(&db, user.id).into_iter().find(|(_, _, v)| Some(v.as_str()) == d.ws.as_deref()) else { return StatusCode::FORBIDDEN.into_response() };
    let key = format!("r8k_{}", hex::encode(rand::random::<[u8; 16]>()));
    let c = db.lock().unwrap();
    let name: String = c.query_row("SELECT name FROM devices WHERE user_code = ?1", params![code], |r| r.get(0)).unwrap_or_default();
    let n = c.execute("UPDATE devices SET status = 'approved', ws = ?1, key = ?2 WHERE user_code = ?3 AND status = 'pending' AND expires > ?4", params![ws_id, key, code, now()]).unwrap_or(0);
    if n == 0 { drop(c); return Redirect::to("/device").into_response(); }
    c.execute("INSERT INTO keys (key_hash, ws, label, created) VALUES (?1, ?2, ?3, ?4)", params![hash(&key), ws_id, name, now()]).ok();
    drop(c);
    auth_page("Connected", &format!(r#"<h1>Connected</h1><p>Your terminal will finish connecting in a moment. Every scan from that machine now shows up in your workspace, live.</p>
<a class="pbtn" style="display:flex;align-items:center;justify-content:center;text-decoration:none" href="/app/w/{view}/start">Back to the dashboard</a>"#)).into_response()
}

/// (id, name, view token) of every workspace the user belongs to.
pub fn workspaces_of(db: &Db, user_id: i64) -> Vec<(i64, String, String)> {
    let c = db.lock().unwrap();
    let mut st = c.prepare("SELECT w.id, w.name, w.view FROM workspaces w JOIN members m ON m.ws = w.id WHERE m.user_id = ?1 ORDER BY w.id").unwrap();
    st.query_map(params![user_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().filter_map(|x| x.ok()).collect()
}

/// Upload keys issued by the device flow (stored hashed).
pub fn ws_for_key(db: &Db, key: &str) -> Option<(i64, String)> {
    let c = db.lock().unwrap();
    let r: Option<(i64, String)> = c.query_row("SELECT w.id, w.view FROM keys k JOIN workspaces w ON w.id = k.ws WHERE k.key_hash = ?1", params![hash(key)], |x| Ok((x.get(0)?, x.get(1)?))).optional().ok().flatten();
    if r.is_some() { c.execute("UPDATE keys SET last_used = ?1 WHERE key_hash = ?2", params![now(), hash(key)]).ok(); }
    r
}

#[cfg(test)]
#[path = "tests/auth.rs"]
mod suite;
