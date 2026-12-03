//! `rot8 serve`: the Rot8 website, locally. Landing page, a domain check, the result page, a JSON API.
//! Binds to 127.0.0.1 only. At most two checks run at once; results are cached for 10 minutes.
//! Checks only connect to public addresses (`REACH`).
use crate::{build_report, discover, outside, report};
use axum::extract::{Query, State};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::get;
use axum::Router;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const INDEX: &str = include_str!("../site/index.html");

/// Finished checks by domain, with when they ran.
type Cache = Arc<Mutex<HashMap<String, (Instant, Arc<crate::model::Report>)>>>;

/// How long a finished check is served from the cache.
const CACHE_TTL: Duration = Duration::from_secs(600);

#[derive(Clone)]
struct App {
    sem: Arc<Semaphore>,
    cache: Cache,
}

impl App {
    fn new() -> Self { App { sem: Arc::new(Semaphore::new(2)), cache: Arc::new(Mutex::new(HashMap::new())) } }
}

#[derive(Deserialize)]
struct Q {
    domain: Option<String>,
}

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Inter+Tight:wght@600&display=swap">
<style>body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#070b24;font-family:Inter,system-ui,sans-serif;color:#b9c3e0}}
.box{{text-align:center;max-width:560px;padding:24px}}h1{{font-family:'Inter Tight',Inter,sans-serif;color:#fff;font-weight:600;font-size:34px;letter-spacing:-.02em;margin:28px 0 10px}}
.spin{{width:56px;height:56px;margin:0 auto;border-radius:50%;border:4px solid rgba(90,162,255,.2);border-top-color:#5aa2ff;animation:s 1s linear infinite}}@keyframes s{{to{{transform:rotate(360deg)}}}}
a{{color:#8ea2d8}}ol{{text-align:left;display:inline-block;line-height:1.9;font-size:15px}}</style></head><body><div class="box">{body}</div></body></html>"#))
}

async fn check(Query(q): Query<Q>) -> Html<String> {
    check_page(q.domain.as_deref().unwrap_or(""))
}

/// The /check page for what the visitor typed: an error page, or a page that fetches the report.
fn check_page(input: &str) -> Html<String> {
    let d = discover::clean(input);
    if !discover::valid_domain(&d) {
        return page("Rot8", &format!("<div style=\"display:flex;justify-content:center\">{}</div><h1>That doesn't look like a domain</h1><p>Try something like <b>yourcompany.com</b>.</p><p><a href=\"/\">Back</a></p>", report::logo(28).replace("#0a1033", "#ffffff")));
    }
    let e = report::esc(&d);
    page(&format!("Checking {e} · Rot8"), &format!(r#"<div style="display:flex;justify-content:center">{logo}</div><div style="height:40px"></div><div class="spin" aria-hidden="true"></div><h1>Checking {e}</h1>
<ol><li>Finding public hostnames: certificate logs, passive DNS, DNS and the site's own links</li><li>Offering each one the hybrid post-quantum key exchange</li><li>Reading the classical fallback and the certificate</li><li>Ranking every endpoint with the decision model</li></ol>
<p style="font-size:13px;margin-top:18px">Public endpoints only, the way a browser connects. Up to a minute.</p>
<script>fetch('/report?domain='+encodeURIComponent({js})).then(r=>r.text()).then(h=>{{document.open();document.write(h);document.close();history.replaceState(null,'','/check?domain='+encodeURIComponent({js}));}}).catch(e=>{{document.querySelector('h1').textContent='The check failed: '+e;}});</script>"#,
        logo = report::logo(30).replace("#0a1033", "#ffffff"), js = serde_json::to_string(&d).unwrap()))
}

/// Whether a check that finished at `at` is still served from the cache at `now`.
fn fresh(at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(at) < CACHE_TTL
}

/// Where the website's checks may connect: public addresses only. A visitor types any domain, and
/// its names may resolve into the network this server runs in (127.0.0.1, 10.0.0.0/8, cloud
/// metadata at 169.254.169.254); those are never probed or fetched.
const REACH: crate::reach::Reach = crate::reach::Reach::PublicOnly;

async fn run_check(app: &App, d: &str) -> anyhow::Result<Arc<crate::model::Report>> {
    run_check_at(app, d, Instant::now()).await
}

/// `run_check` with the cache read as of `now`.
async fn run_check_at(app: &App, d: &str, now: Instant) -> anyhow::Result<Arc<crate::model::Report>> {
    if let Some((t, r)) = app.cache.lock().unwrap().get(d)
        && fresh(*t, now) { return Ok(r.clone()); }
    let _permit = app.sem.acquire().await?;
    let (eps, f, run, notes) = outside(d, &[], &[], true, 60, REACH).await;
    let r = Arc::new(build_report(d, "check", eps, f, vec![run], notes, None));
    app.cache.lock().unwrap().insert(d.to_string(), (Instant::now(), r.clone()));
    Ok(r)
}

async fn report_page(State(app): State<App>, Query(q): Query<Q>) -> Response {
    let d = discover::clean(q.domain.as_deref().unwrap_or(""));
    if !discover::valid_domain(&d) { return Html("<p>Not a domain</p>".to_string()).into_response(); }
    match run_check(&app, &d).await {
        Ok(r) => Html(report::html(&r, true)).into_response(),
        Err(e) => Html(format!("<p>Check failed: {}</p>", report::esc(&e.to_string()))).into_response(),
    }
}

async fn api(State(app): State<App>, Query(q): Query<Q>) -> Response {
    let d = discover::clean(q.domain.as_deref().unwrap_or(""));
    if !discover::valid_domain(&d) { return Json(serde_json::json!({"error": "not a domain"})).into_response(); }
    match run_check(&app, &d).await {
        Ok(r) => Json(serde_json::to_value(&*r).unwrap()).into_response(),
        Err(e) => Json(serde_json::json!({"error": e.to_string()})).into_response(),
    }
}

/// The dashboard's state for a database file (created and migrated if needed) and a configuration.
pub fn state(data: &str, config: crate::auth::Config) -> anyhow::Result<crate::live::DashState> {
    Ok(crate::live::DashState { db: crate::dash::open(data)?, live: Arc::new(Mutex::new(HashMap::new())), config: Arc::new(config) })
}

/// The whole web app (website, domain check, dashboard, accounts, agent API) for a given state.
/// `run` serves it; tests drive it in memory with `tower::ServiceExt::oneshot`.
pub fn router(state: crate::live::DashState) -> Router {
    router_with(state, App::new())
}

/// The router with a given check state (tests seed its cache).
fn router_with(state: crate::live::DashState, app: App) -> Router {
    use crate::dash;
    use axum::routing::post;
    let dashboard = Router::new()
        .route("/app", get(crate::onboard::home))
        .route("/signin", get(crate::auth::signin))
        .route("/signout", post(crate::auth::signout))
        .route("/auth/email", post(crate::auth::email_start))
        .route("/auth/email/verify", get(crate::auth::email_verify))
        .route("/auth/google", get(crate::auth::google_start))
        .route("/auth/google/callback", get(crate::auth::google_callback))
        .route("/device", get(crate::auth::device_page).post(crate::auth::device_decide))
        .route("/api/device/start", post(crate::auth::device_start))
        .route("/api/device/poll", post(crate::auth::device_poll))
        .route("/app/w/{view}/start", get(crate::onboard::start))
        .route("/app/w/{view}/status", get(crate::onboard::status))
        .route("/app/w/{view}/agents", get(crate::onboard::agents))
        .route("/app/w/{view}/agents/new", post(crate::onboard::key_new))
        .route("/app/w/{view}/agents/revoke", post(crate::onboard::key_revoke))
        .route("/install.sh", get(crate::onboard::install_sh))
        .route("/kubernetes.yaml", get(crate::onboard::k8s_yaml))
        .route("/app/new", post(dash::create))
        .route("/app/w/{view}", get(dash::overview))
        .route("/app/w/{view}/locks", get(dash::locks))
        .route("/app/w/{view}/lock/{idx}", get(dash::lock))
        .route("/app/w/{view}/rules", get(dash::rules))
        .route("/app/w/{view}/scans", get(dash::scan_list))
        .route("/app/w/{view}/scan/{sid}", get(dash::scan_page))
        .route("/app/w/{view}/scan/{sid}/report", get(dash::scan_report))
        .route("/app/w/{view}/scan/{sid}/cbom", get(dash::scan_cbom))
        .route("/app/w/{view}/scan/{sid}/lock/{idx}", get(dash::scan_lock))
        .route("/app/w/{view}/upload", get(dash::upload_page))
        .route("/app/w/{view}/cbom", get(dash::cbom))
        .route("/api/workspace", get(dash::whoami))
        .route("/api/runs", post(crate::live::create))
        .route("/api/runs/{id}/events", post(crate::live::events).layer(axum::extract::DefaultBodyLimit::max(5 * 1024 * 1024)))
        .route("/app/w/{view}/live/{id}", get(crate::live::page))
        .route("/app/w/{view}/live/{id}/events", get(crate::live::stream))
        .route("/api/upload", post(dash::upload).layer(axum::extract::DefaultBodyLimit::max(25 * 1024 * 1024)))
        .with_state(state);
    Router::new()
        .route("/", get(|| async { Html(INDEX) }))
        .route("/check", get(check))
        .route("/assets/brands/{file}", get(crate::ui::serve_brand))
        .route("/report", get(report_page))
        .route("/api/check", get(api))
        .with_state(app)
        .merge(dashboard)
}

pub async fn run(port: u16, bind: &str, data: &str) -> anyhow::Result<()> {
    // the only place the web app reads its environment
    let router = router(state(data, crate::auth::Config::from_env())?);
    let listener = tokio::net::TcpListener::bind((bind, port)).await?;
    println!("\n  Rot8 website and dashboard on http://{}:{port}  (dashboard: /app, data: {data})  Ctrl+C to stop\n", if bind == "127.0.0.1" { "localhost" } else { bind });
    axum::serve(listener, router).await?;
    Ok(())
}

#[cfg(test)]
#[path = "tests/server.rs"]
mod suite;
