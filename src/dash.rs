//! The dashboard: workspaces, opt-in uploads from the scanner, and the Overview, Locks, Lock,
//! Decision model and Scans pages. Storage is one SQLite file. A workspace has two secrets: an
//! upload key (used by `rot8 scan --upload`) and a view token (in the dashboard link).
use crate::model::*;
use crate::report::{esc, fix_tag, logo, pill, ring, CSS};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Form, Json};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use std::sync::{Arc, Mutex};

pub type Db = Arc<Mutex<Connection>>;

pub fn open(path: &str) -> anyhow::Result<Db> {
    let c = Connection::open(path)?;
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS workspaces (id INTEGER PRIMARY KEY, name TEXT NOT NULL, upload_key TEXT UNIQUE NOT NULL, view TEXT UNIQUE NOT NULL, created TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, ws INTEGER NOT NULL, at TEXT NOT NULL, target TEXT NOT NULL, mode TEXT NOT NULL,
             score INTEGER NOT NULL, now INTEGER, next INTEGER, later INTEGER, vendor INTEGER, safe INTEGER, locks INTEGER, findings INTEGER, json TEXT NOT NULL);",
    )?;
    Ok(Arc::new(Mutex::new(c)))
}

fn token() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

pub struct Ws {
    pub id: i64,
    pub name: String,
    pub view: String,
}

/// The workspace an upload key belongs to: (id, view token).
pub fn auth_ws(db: &Db, headers: &HeaderMap) -> Option<(i64, String)> {
    let key = headers.get("authorization").and_then(|h| h.to_str().ok()).and_then(|h| h.strip_prefix("Bearer "))?.to_string();
    db.lock().unwrap().query_row("SELECT id, view FROM workspaces WHERE upload_key = ?1", params![key], |x| Ok((x.get(0)?, x.get(1)?))).optional().ok().flatten()
}

/// The dashboard shell for pages outside this module (the live view).
pub fn page_shell(db: &Db, ws: &Ws, active: &str, body: &str) -> Html<String> {
    let s = scans(db, ws.id);
    shell(ws, active, s.first().map(|x| x.4.locks.len()).unwrap_or(0), s.len(), body)
}

pub fn ws_by_view(db: &Db, view: &str) -> Option<Ws> {
    db.lock().unwrap().query_row("SELECT id, name, view FROM workspaces WHERE view = ?1", params![view], |r| Ok(Ws { id: r.get(0)?, name: r.get(1)?, view: r.get(2)? })).optional().ok().flatten()
}

fn scans(db: &Db, ws: i64) -> Vec<(i64, String, String, u32, Report)> {
    let c = db.lock().unwrap();
    let mut st = c.prepare("SELECT id, at, target, score, json FROM scans WHERE ws = ?1 ORDER BY id DESC").unwrap();
    st.query_map(params![ws], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, u32>(3)?, r.get::<_, String>(4)?)))
        .unwrap().filter_map(|x| x.ok()).filter_map(|(i, a, t, s, j)| serde_json::from_str::<Report>(&j).ok().map(|r| (i, a, t, s, r))).collect()
}

// ------------------------------------------------------------------ page shell
const APP_CSS: &str = r#"
.app{display:flex;flex-wrap:wrap;min-height:100vh}
.side{flex:1 1 232px;max-width:256px;background:#fff;border-right:1px solid var(--line);padding:22px 14px 18px;display:flex;flex-direction:column;gap:22px}
.ws{display:flex;align-items:center;gap:10px;height:46px;padding:0 12px;border-radius:11px;border:1px solid var(--line);background:var(--ground)}
.ws i{width:26px;height:26px;border-radius:7px;background:var(--ink);color:#fff;font-size:12px;font-weight:700;display:flex;align-items:center;justify-content:center;font-style:normal}
.ws b{display:block;font-size:13.5px;color:var(--ink)}.ws span{display:block;font-size:11.5px;color:var(--muted)}
.nav{display:flex;flex-direction:column;gap:2px}.nav a{display:flex;align-items:center;gap:11px;height:38px;padding:0 12px;border-radius:9px;font-size:14px;font-weight:500;color:var(--body)}
.nav a.on{background:#eef4ff;color:#1d4ed8;font-weight:600}.nav a em{margin-left:auto;font-style:normal;font-size:12px;color:var(--muted)}
.help{margin-top:auto;border-radius:14px;border:1px solid var(--line);padding:16px;background:var(--ground);font-size:12.5px;line-height:1.45;color:var(--body)}.help b{display:block;font-size:13px;color:var(--ink);margin-bottom:4px}
.main{flex:999 1 560px;min-width:0;padding:30px 40px 56px}.inner{max-width:1120px;margin:0 auto}
.ph{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;flex-wrap:wrap}.ph h1{font-size:30px;margin:0}
.leadx{margin:22px 0 0;font-size:18px;line-height:1.5;color:var(--text);max-width:880px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:20px;margin-top:26px}
.c{background:#fff;border:1px solid var(--line);border-radius:18px;padding:24px}.c h2{margin:0;font-family:'Inter Tight',Inter,sans-serif;font-size:18px;font-weight:600;color:var(--ink)}
.row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.bar{display:flex;gap:2px;margin-top:20px}.bar div{height:14px;border-radius:3px;min-width:6px}
.leg{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:16px;margin-top:18px}.leg span{display:flex;align-items:center;gap:7px;font-size:13px;color:var(--body)}
.leg i{width:9px;height:9px;border-radius:2px;display:block}.leg b{display:block;font-family:'Inter Tight',Inter,sans-serif;font-size:24px;font-weight:600;color:var(--ink);margin-top:4px}
.top{display:grid;grid-template-columns:34px minmax(200px,1.3fr) minmax(200px,1.4fr) 130px;gap:16px;align-items:center;padding:15px 4px;border-top:1px solid var(--line2)}
.rk{width:28px;height:28px;border-radius:8px;background:#fef3f2;color:#b42318;font-size:13px;font-weight:700;display:flex;align-items:center;justify-content:center}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:22px}.chips a{display:inline-flex;gap:7px;height:34px;align-items:center;padding:0 13px;border-radius:9px;border:1px solid var(--line);background:#fff;color:var(--text);font-size:13px;font-weight:600}
.chips a.on{background:var(--ink);border-color:var(--ink);color:#fff}.chips a span{font-weight:500;opacity:.7}
.code{font-family:'JetBrains Mono',monospace;font-size:13px;background:#0b1230;color:#e6ebfa;border-radius:12px;padding:14px 16px;overflow-x:auto;white-space:pre}
.field{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px}.field input{flex:1 1 280px;height:46px;border-radius:11px;border:1px solid var(--line);padding:0 14px;font:inherit;font-size:15px}
.field button{height:46px;padding:0 20px;border-radius:11px;border:0;background:var(--blue);color:#fff;font:inherit;font-weight:600;font-size:15px;cursor:pointer}
"#;

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{t} · Rot8</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Inter+Tight:wght@600&family=JetBrains+Mono:wght@400;500;600&display=swap">
<style>{CSS}{APP_CSS}</style></head><body>{body}</body></html>"#, t = esc(title)))
}

fn shell(ws: &Ws, active: &str, nlocks: usize, nscans: usize, body: &str) -> Html<String> {
    let v = &ws.view;
    let item = |name: &str, href: String, count: Option<usize>| {
        let ic = match name { "Overview" => "layout-dashboard", "Locks" => "lock", "Decision model" => "scale", "Scans" => "history", _ => "upload" };
        let on = name == active;
        format!("<a class=\"{}\" href=\"{href}\">{}{name}{}</a>", if on { "on" } else { "" }, crate::ui::icon(ic, 17, if on { "#2563eb" } else { "#606781" }),
            count.map(|c| format!("<em>{c}</em>")).unwrap_or_default())
    };
    let nav = [item("Overview", format!("/app/w/{v}"), None), item("Locks", format!("/app/w/{v}/locks"), Some(nlocks)),
               item("Decision model", format!("/app/w/{v}/rules"), None), item("Scans", format!("/app/w/{v}/scans"), Some(nscans)),
               item("Upload a scan", format!("/app/w/{v}/upload"), None)].concat();
    let initial = ws.name.chars().next().unwrap_or('W').to_ascii_uppercase();
    page(&ws.name, &format!(r#"<div class="app"><aside class="side"><a href="/app/w/{v}" aria-label="Rot8" style="padding:0 10px">{logo}</a>
<div class="ws"><i>{initial}</i><div><b>{name}</b><span>Workspace</span></div><span style="margin-left:auto">{chev}</span></div><nav class="nav">{nav}</nav>
<div class="help"><img src="/assets/brands/ini8.svg" alt="INI8 Labs" style="height:15px;display:block;margin-bottom:12px"><b>Need a hand rotating?</b>INI8 Labs engineers can work through the plan with your team.<br><a href="/#review" style="font-weight:600">Book a readiness review →</a></div></aside>
<main class="main"><div class="inner">{body}</div></main></div>"#, logo = logo(24), name = esc(&ws.name), chev = crate::ui::icon("chevron-down", 15, "#606781")))
}

const FILL: [(Prio, &str, &str); 5] = [(Prio::Now, "#d92d20", "Rotate now"), (Prio::Next, "#f79009", "Next"), (Prio::Later, "#a3abc2", "Later"), (Prio::Vendor, "#cfd4e2", "Vendor"), (Prio::Safe, "#32a071", "Safe")];

fn count(c: &Counts, p: Prio) -> usize {
    match p { Prio::Now => c.now, Prio::Next => c.next, Prio::Later => c.later, Prio::Vendor => c.vendor, Prio::Safe => c.safe }
}

fn trend(scores: &[(String, u32)]) -> String {
    if scores.len() < 2 { return "<p class=\"muted\" style=\"font-size:13px;margin:0\">The trend appears after a second scan of the same domain, repositories and images.</p>".into(); }
    let (w, h, px, top, bot) = (300.0f32, 104.0f32, 34.0f32, 26.0f32, 22.0f32);
    let n = scores.len();
    let pts: Vec<(f32, f32)> = scores.iter().enumerate().map(|(i, (_, v))| (px + i as f32 * (w - 2.0 * px) / (n - 1) as f32, top + (1.0 - *v as f32 / 100.0) * (h - top - bot))).collect();
    let path = pts.iter().enumerate().map(|(i, (x, y))| format!("{}{x:.1} {y:.1}", if i == 0 { "M" } else { " L" })).collect::<String>();
    let dots = pts.iter().zip(scores).map(|((x, y), (d, v))| format!("<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"4.5\" fill=\"#fff\" stroke=\"#2563eb\" stroke-width=\"2\"/><text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"11.5\" font-weight=\"600\" fill=\"#0a1033\">{v}</text><text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-size=\"11\" fill=\"#606781\">{}</text>", y - 10.0, h - 4.0, esc(d))).collect::<String>();
    format!("<svg role=\"img\" aria-label=\"Readiness by scan\" viewBox=\"0 0 {w} {h}\" width=\"100%\" style=\"max-width:{w}px;font-family:Inter,sans-serif\"><line x1=\"{px}\" x2=\"{}\" y1=\"{}\" y2=\"{}\" stroke=\"#e6e8f0\"/><path d=\"{path}\" fill=\"none\" stroke=\"#2563eb\" stroke-width=\"2\"/>{dots}</svg>", w - px, h - bot, h - bot)
}

/// Where a lock was found, as small icon + label pairs.
fn places_inline(places: &[Place]) -> String {
    let mut kinds: Vec<&str> = vec![];
    for p in places { if !kinds.contains(&p.kind.as_str()) { kinds.push(&p.kind); } }
    kinds.iter().map(|k| format!("<span style=\"display:inline-flex;align-items:center;gap:5px;font-size:12.5px;color:var(--body)\">{}{}</span>",
        crate::ui::icon(crate::ui::place_icon(k), 14, "#606781"), if *k == "Outside" { "Outside" } else { k })).collect()
}

/// The canvas's deadline strip: today, 2030 (deprecated), 2035 (disallowed).
fn deadlines(safe: usize, total: usize) -> String {
    format!(r#"<section class="c" style="margin-top:20px"><div class="row"><h2>Deadlines</h2><span class="muted" style="font-size:13px">{safe} of {total} locks already safe</span></div>
<div style="position:relative;height:70px;margin-top:18px"><div style="position:absolute;left:0;right:0;top:5px;height:2px;background:var(--line)"></div>
<div style="position:absolute;left:0;width:33%;top:5px;height:2px;background:linear-gradient(90deg,#0a1033,#d92d20)"></div>
<div style="position:absolute;left:0;top:0"><div style="width:12px;height:12px;border-radius:50%;background:#fff;border:3px solid #0a1033;box-sizing:border-box"></div><div style="font-size:13px;font-weight:600;color:var(--ink);margin-top:10px">Today</div></div>
<div style="position:absolute;left:33%;top:0;transform:translateX(-50%);text-align:center"><div style="width:12px;height:12px;border-radius:50%;background:#fff;border:3px solid #d92d20;box-sizing:border-box;margin:0 auto"></div><div style="font-size:13px;font-weight:600;color:#b42318;margin-top:10px">2030</div><div class="muted" style="font-size:12px;white-space:nowrap">RSA and ECC deprecated</div></div>
<div style="position:absolute;left:88%;top:0;transform:translateX(-50%);text-align:center"><div style="width:12px;height:12px;border-radius:50%;background:#fff;border:3px solid #475069;box-sizing:border-box;margin:0 auto"></div><div style="font-size:13px;font-weight:600;color:var(--body);margin-top:10px">2035</div><div class="muted" style="font-size:12px">Disallowed</div></div></div>
<div class="muted" style="font-size:12px;margin-top:8px">Dates from NIST IR 8547 (draft).</div></section>"#)
}

fn short_date(at: &str) -> String {
    let p: Vec<&str> = at.split(',').next().unwrap_or(at).split_whitespace().collect();
    match p.as_slice() { [d, m, ..] => format!("{d} {}", &m[..m.len().min(3)]), _ => at.to_string() }
}

// ------------------------------------------------------------------ handlers
pub async fn home() -> Html<String> {
    page("Dashboard", &format!(r#"<main class="wrap" style="max-width:720px;padding-top:80px">{}<h1 style="margin-top:36px">Your Rot8 dashboard</h1>
<p class="lead" style="max-width:600px">Keep every scan in one place: the overview, every lock and its rules, and your progress between scans. Uploads are opt-in and carry the inventory only: algorithms, key sizes, hostnames and file paths, never keys or code.</p>
<form method="post" action="/app/new" class="field"><label style="position:absolute;width:1px;height:1px;overflow:hidden">Workspace name</label>
<input name="name" placeholder="Your company or team" required maxlength="60"><button type="submit">Create workspace</button></form></main>"#, logo(30)))
}

#[derive(Deserialize)]
pub struct NewWs {
    name: String,
}

pub async fn create(State(db): State<Db>, Form(f): Form<NewWs>) -> Response {
    let name: String = f.name.trim().chars().filter(|c| !c.is_control()).take(60).collect();
    if name.is_empty() { return Redirect::to("/app").into_response(); }
    let (key, view) = (format!("r8k_{}", token()), token());
    db.lock().unwrap().execute("INSERT INTO workspaces (name, upload_key, view, created) VALUES (?1, ?2, ?3, ?4)", params![name, key, view, crate::now_string()]).ok();
    // the upload key is shown once, on this redirect target
    Redirect::to(&format!("/app/w/{view}/upload?key={key}")).into_response()
}

#[derive(Deserialize)]
pub struct KeyQ {
    key: Option<String>,
}

pub async fn upload_page(State(db): State<Db>, Path(view): Path<String>, Query(q): Query<KeyQ>, headers: HeaderMap) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let host = headers.get("host").and_then(|h| h.to_str().ok()).unwrap_or("localhost:8088");
    let s = scans(&db, ws.id);
    let key = q.key.filter(|k| k.starts_with("r8k_")).unwrap_or_else(|| "YOUR_UPLOAD_KEY".into());
    let shown = key != "YOUR_UPLOAD_KEY";
    let body = format!(r#"<div class="ph"><div><div class="kicker">Upload a scan</div><h1>Send a scan to {name}</h1></div></div>
<p class="leadx">Run the scanner where your code and network are. It shows what it will send and asks before uploading.</p>
<div class="c" style="margin-top:26px"><h2>1 · Run the scan and upload</h2>
<p class="muted" style="font-size:14px;margin:8px 0 14px">Add <span class="mono">--upload</span> and your workspace key to any <span class="mono">rot8 scan</span> or <span class="mono">rot8 check</span>.</p>
<div class="code">rot8 scan --domain yourcompany.com --repos ./code \
     --upload http://{host} --key {key}</div>
{note}</div>
<div class="c" style="margin-top:20px"><h2>2 · What leaves your machine</h2><p style="font-size:14px;line-height:1.6;color:var(--body);margin:10px 0 0">The inventory only: algorithms, key sizes, hostnames, file paths, priorities and the rules that fired. Never keys, never source code: code snippets are removed before upload.</p></div>
<div class="c" style="margin-top:20px"><h2>3 · Open your dashboard</h2><p style="font-size:14px;color:var(--body);margin:10px 0 0">Bookmark this link; it is the key to view this workspace: <a class="mono" href="/app/w/{view}">http://{host}/app/w/{view}</a></p></div>"#,
        name = esc(&ws.name), host = esc(host), key = esc(&key), view = esc(&view),
        note = if shown { "<p style=\"font-size:13px;color:#b54708;margin:12px 0 0\">Copy this key now: it is shown only once.</p>" } else { "" });
    shell(&ws, "Upload a scan", s.first().map(|x| x.4.locks.len()).unwrap_or(0), s.len(), &body).into_response()
}

/// GET /api/workspace with the upload key: confirms the key and names the workspace (used by `rot8 connect`).
pub async fn whoami(State(db): State<Db>, headers: HeaderMap) -> Response {
    let key = headers.get("authorization").and_then(|h| h.to_str().ok()).and_then(|h| h.strip_prefix("Bearer ")).unwrap_or("").to_string();
    let found: Option<(String, String)> = db.lock().unwrap().query_row("SELECT name, view FROM workspaces WHERE upload_key = ?1", params![key], |x| Ok((x.get(0)?, x.get(1)?))).optional().ok().flatten();
    match found {
        Some((name, view)) => Json(serde_json::json!({"name": name, "dashboard": format!("/app/w/{view}")})).into_response(),
        None => (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unknown upload key"}))).into_response(),
    }
}

pub async fn upload(State(db): State<Db>, State(live): State<crate::live::Live>, headers: HeaderMap, Json(mut r): Json<Report>) -> Response {
    let key = headers.get("authorization").and_then(|h| h.to_str().ok()).and_then(|h| h.strip_prefix("Bearer ")).unwrap_or("").to_string();
    let found: Option<(i64, String)> = db.lock().unwrap().query_row("SELECT id, view FROM workspaces WHERE upload_key = ?1", params![key], |x| Ok((x.get(0)?, x.get(1)?))).optional().ok().flatten();
    let Some((ws, view)) = found else { return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unknown upload key"}))).into_response() };
    for l in r.locks.iter_mut() { if l.id.starts_with("code:") { l.extra = None; } }
    let c = &r.counts;
    let json = serde_json::to_string(&r).unwrap_or_default();
    db.lock().unwrap().execute("INSERT INTO scans (ws, at, target, mode, score, now, next, later, vendor, safe, locks, findings, json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![ws, r.when, r.target, r.mode, r.score, c.now as i64, c.next as i64, c.later as i64, c.vendor as i64, c.safe as i64, r.locks.len() as i64, r.findings as i64, json]).ok();
    if let Some(run) = headers.get("x-rot8-run").and_then(|h| h.to_str().ok()) {
        crate::live::push(&live, run, serde_json::json!({"t": "done", "score": r.score, "locks": r.locks.len(), "findings": r.findings, "ring": ring(r.score),
            "counts": {"now": c.now, "next": c.next, "later": c.later, "vendor": c.vendor, "safe": c.safe}, "dashboard": format!("/app/w/{view}"),
            "top": r.locks.iter().enumerate().filter(|(_, l)| l.priority != Prio::Safe).take(4).map(|(i, l)| serde_json::json!({"i": i, "title": l.title, "what": l.what,
                "prio": l.priority.label(), "cls": match l.priority { Prio::Now => "now", Prio::Next => "next", _ => "later" }, "action": l.action})).collect::<Vec<_>>()}));
    }
    Json(serde_json::json!({"ok": true, "dashboard": format!("/app/w/{view}")})).into_response()
}

fn empty(ws: &Ws, active: &str) -> Response {
    shell(ws, active, 0, 0, &format!(r#"<h1>{}</h1><p class="leadx">No scans yet. Upload your first scan and this page fills in.</p><p><a class="btn dark" href="/app/w/{}/upload">How to upload a scan</a></p>"#, esc(&ws.name), ws.view)).into_response()
}

pub async fn overview(State(db): State<Db>, State(live): State<crate::live::Live>, Path(view): Path<String>) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let banner = crate::live::running(&live, ws.id).map(|(id, t)| format!(
        "<a href=\"/app/w/{view}/live/{id}\" style=\"display:flex;align-items:center;gap:10px;margin:0 0 18px;padding:12px 16px;border-radius:12px;background:#eef4ff;color:#1d4ed8;font-weight:600;font-size:14px\"><span style=\"width:9px;height:9px;border-radius:50%;background:#2563eb\"></span>A scan of {} is running now. Watch it live →</a>", esc(&t))).unwrap_or_default();
    let s = scans(&db, ws.id);
    let Some((sid, at, target, _, r)) = s.first() else {
        return if banner.is_empty() { empty(&ws, "Overview") } else { shell(&ws, "Overview", 0, 0, &format!("<h1>{}</h1>{banner}<p class=\"leadx\">The first scan is running. Results land here when it finishes.</p>", esc(&ws.name))).into_response() };
    };
    let c = &r.counts;
    let total: usize = FILL.iter().map(|(p, _, _)| count(c, *p)).sum::<usize>().max(1);
    let bar = FILL.iter().filter(|(p, _, _)| count(c, *p) > 0).map(|(p, col, _)| format!("<div style=\"flex:{} 1 0;background:{col}\" title=\"{}\"></div>", count(c, *p), p.label())).collect::<String>();
    let leg = FILL.iter().map(|(p, col, name)| format!("<div><span><i style=\"background:{col}\"></i>{name}</span><b>{}</b></div>", count(c, *p))).collect::<String>();
    let quick = r.locks.iter().filter(|l| l.priority == Prio::Now && (l.fix == "Quick win" || l.fix == "Config change")).count();
    // compare only scans that looked at the same things (same domain, repositories and images)
    let scope = |rep: &Report| { let mut t: Vec<String> = rep.engines.iter().map(|e| e.target.clone()).collect(); t.sort(); t.dedup(); t };
    let mine = scope(r);
    let same: Vec<&(i64, String, String, u32, Report)> = s.iter().filter(|x| scope(&x.4) == mine).collect();
    let same_day = same.iter().take(6).all(|x| short_date(&x.1) == short_date(&same[0].1));
    let mut scores: Vec<(String, u32)> = same.iter().take(6).map(|x| (if same_day { x.1.split(", ").nth(1).unwrap_or("").replace(" UTC", "") } else { short_date(&x.1) }, x.3)).collect();
    scores.reverse();
    let delta = if same.len() > 1 { r.score as i64 - same.last().unwrap().3 as i64 } else { 0 };
    let tops = r.locks.iter().enumerate().filter(|(_, l)| l.priority == Prio::Now).take(5).map(|(i, l)| format!(
        "<div class=\"top\"><div class=\"rk\">{}</div><div><a href=\"/app/w/{v}/lock/{i}\" style=\"font-size:14.5px;font-weight:600;color:var(--ink)\">{}</a><div style=\"display:flex;align-items:center;gap:10px;margin-top:5px;flex-wrap:wrap\"><span class=\"mono muted\" style=\"font-size:12px\">{}</span>{}</div></div><div style=\"font-size:13.5px;line-height:1.45;color:var(--body)\">{}</div><div>{}</div></div>",
        l.rank, esc(&l.title), esc(&l.algorithm), places_inline(&l.places), esc(&l.action), fix_tag(&l.fix), v = ws.view)).collect::<String>();
    let n_ep = r.endpoints.len();
    let n_repo = r.engines.iter().filter(|e| e.name.starts_with("rot8 file scan")).count();
    let n_img = r.engines.iter().filter(|e| e.name.starts_with("rot8 image")).count();
    let src = |ic: &str, n: usize, w: &str| if n == 0 { String::new() } else { format!("<span style=\"display:inline-flex;align-items:center;gap:6px\">{}{n} {w}</span>", crate::ui::icon(ic, 15, "#606781")) };
    let sources = format!("<div style=\"display:flex;gap:22px;flex-wrap:wrap\">{}{}{}</div>", src("globe", n_ep, "endpoints"), src("folder-git-2", n_repo, "repositories"), src("container", n_img, "images"));
    let body = format!(r#"{banner}<div class="ph"><div><h1>Overview</h1><div class="meta">Last scan <a href="/app/w/{v}/scan/{sid}">{at} · {target}</a></div></div><div style="display:flex;gap:10px"><a class="btn" href="/app/w/{v}/cbom">{dl}Download CBOM</a><a class="btn dark" href="/app/w/{v}/upload">{rf}New scan</a></div></div>
<p class="leadx"><b>{nowline}</b> {quickline}</p>
<div class="grid2"><div class="c"><div class="row"><h2>Readiness</h2>{delta}</div><div style="display:flex;align-items:center;gap:28px;margin-top:18px;flex-wrap:wrap">{ring}<div style="flex:1 1 160px;min-width:0">{trend}</div></div></div>
<div class="c"><div class="row"><h2>{total} locks</h2><span class="muted" style="font-size:13px">{findings} findings, merged</span></div><div class="bar">{bar}</div><div class="leg">{leg}</div>
<div class="muted" style="font-size:13px;margin-top:16px;padding-top:14px;border-top:1px solid var(--line2)">{sources}</div></div></div>
{rotate}{scanned}{deadlines}"#,
        deadlines = deadlines(c.safe, total), banner = banner, sid = sid, scanned = crate::report::scanned_table_with(r, true), dl = crate::ui::icon("download", 16, "currentColor"), rf = crate::ui::icon("refresh-cw", 16, "currentColor"), at = esc(at), target = esc(target), v = ws.view, total = total,
        rotate = if c.now > 0 {
            format!("<div class=\"c\" style=\"margin-top:20px\"><div class=\"row\"><h2>Rotate now</h2><a href=\"/app/w/{v}/locks?p=now\" style=\"font-size:13.5px;font-weight:600\">See all {n} →</a></div><div style=\"font-size:13.5px;color:var(--body);margin:4px 0 14px\">Ranked by exposure first, then by the size of the fix.</div>{tops}</div>", v = ws.view, n = c.now)
        } else {
            let other = r.locks.iter().find(|l| l.priority != Prio::Safe);
            format!("<div class=\"c\" style=\"margin-top:20px\"><div class=\"row\"><h2>Nothing to rotate now</h2><a href=\"/app/w/{v}/locks\" style=\"font-size:13.5px;font-weight:600\">See all locks →</a></div><p style=\"font-size:14px;color:var(--body);margin:8px 0 0\">{}</p></div>",
                other.map(|l| format!("Next on the list: <b style=\"color:var(--ink)\">{}</b> ({}): {}", esc(&l.title), l.priority.label(), esc(&l.action))).unwrap_or_else(|| "Every lock found is already post-quantum.".into()), v = ws.view)
        },
        nowline = match c.now { 0 => "Nothing needs rotating now.".to_string(), 1 => "1 lock needs rotating now.".to_string(), n => format!("{n} locks need rotating now.") }, findings = r.findings, ring = ring(r.score), trend = trend(&scores),
        quickline = if quick > 0 { format!("{quick} of them are config changes your team could make this week.") } else { String::new() },
        delta = if delta != 0 { format!("<span class=\"pill {}\">{}{}{} since the first scan of this scope</span>", if delta > 0 { "safe" } else { "now" }, crate::ui::icon(if delta > 0 { "arrow-up-right" } else { "triangle-alert" }, 13, "currentColor"), if delta > 0 { "+" } else { "" }, delta) } else { String::new() });
    shell(&ws, "Overview", r.locks.len(), s.len(), &body).into_response()
}

#[derive(Deserialize)]
pub struct PQ {
    p: Option<String>,
}

pub async fn locks(State(db): State<Db>, Path(view): Path<String>, Query(q): Query<PQ>) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let s = scans(&db, ws.id);
    let Some((_, at, _, _, r)) = s.first() else { return empty(&ws, "Locks") };
    let want = q.p.unwrap_or_default();
    let filt = |l: &Lock| match want.as_str() { "now" => l.priority == Prio::Now, "next" => l.priority == Prio::Next, "later" => l.priority == Prio::Later,
                                                 "vendor" => l.priority == Prio::Vendor, "safe" => l.priority == Prio::Safe, _ => true };
    let chips = [("", "All", r.locks.len()), ("now", "Rotate now", r.counts.now), ("next", "Next", r.counts.next), ("later", "Later", r.counts.later),
                 ("vendor", "Vendor", r.counts.vendor), ("safe", "Safe", r.counts.safe)]
        .iter().map(|(k, n, c)| format!("<a class=\"{}\" href=\"/app/w/{}/locks{}\">{n}<span>{c}</span></a>", if *k == want { "on" } else { "" }, ws.view, if k.is_empty() { String::new() } else { format!("?p={k}") })).collect::<String>();
    let rows = r.locks.iter().enumerate().filter(|(_, l)| filt(l)).map(|(i, l)| format!(
        "<tr><td>{}</td><td class=\"name\"><b><a href=\"/app/w/{v}/lock/{i}\" style=\"color:var(--ink)\">{}</a></b><span>{}</span></td><td><span class=\"mono\">{}</span></td><td class=\"places\">{}</td><td>{}</td></tr>",
        pill(l.priority, if l.rank > 0 { Some(format!("Rotate now · #{}", l.rank)) } else { None }.as_deref()), esc(&l.title), esc(&l.what), esc(&l.algorithm),
        l.places.iter().take(3).map(|p| format!("<div title=\"{}\">{}<span class=\"mono\">{}</span></div>", esc(&p.kind), crate::ui::icon(crate::ui::place_icon(&p.kind), 14, "#606781"), esc(&p.path))).collect::<String>(),
        fix_tag(&l.fix), v = ws.view)).collect::<String>();
    let body = format!(r#"<div class="ph"><div><h1>Locks</h1><div class="meta">{n} locks from the scan on {at}</div></div><a class="btn" href="/app/w/{v}/cbom">Download CBOM</a></div>
<div class="chips">{chips}</div><section class="card" style="margin-top:18px"><div class="scroll"><table><thead><tr><th>Priority</th><th>Lock</th><th>Algorithm</th><th>Found in</th><th>Fix</th></tr></thead><tbody>{rows}</tbody></table></div></section>"#,
        n = r.locks.len(), at = esc(at), v = ws.view);
    shell(&ws, "Locks", r.locks.len(), s.len(), &body).into_response()
}

pub async fn lock(State(db): State<Db>, Path((view, idx)): Path<(String, usize)>) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let s = scans(&db, ws.id);
    let Some(l) = s.first().and_then(|x| x.4.locks.get(idx)).cloned() else { return (StatusCode::NOT_FOUND, "No such lock").into_response() };
    let back = format!("/app/w/{}/locks", ws.view);
    lock_page(&ws, &l, &back, "Locks", s.first().map(|x| x.4.locks.len()).unwrap_or(0), s.len())
}

/// A lock from a specific scan.
pub async fn scan_lock(State(db): State<Db>, Path((view, sid, idx)): Path<(String, i64, usize)>) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let s = scans(&db, ws.id);
    let Some(l) = s.iter().find(|x| x.0 == sid).and_then(|x| x.4.locks.get(idx)).cloned() else { return (StatusCode::NOT_FOUND, "No such lock").into_response() };
    let back = format!("/app/w/{}/scan/{sid}", ws.view);
    lock_page(&ws, &l, &back, "Scan", s.first().map(|x| x.4.locks.len()).unwrap_or(0), s.len())
}

fn lock_page(ws: &Ws, l: &Lock, back: &str, back_label: &str, nlocks: usize, nscans: usize) -> Response {
    let rule_icon = |r: &str| match r { "R1" | "R2" => "globe", "M1" => "hourglass", "F2" => "zap", "R4" => "shield-check", "R5" => "code", "R6" | "R7" | "S1" => "key-round",
        "R8" => "building-2", "R9" => "shield-check", "R10" => "arrow-up-right", "R11" => "container", _ => "info" };
    let hits = l.hits.iter().map(|h| format!("<div class=\"top\" style=\"grid-template-columns:36px 44px minmax(0,1fr) auto\"><span style=\"width:36px;height:36px;border-radius:10px;background:var(--ground);border:1px solid var(--line);display:flex;align-items:center;justify-content:center\">{}</span><span class=\"mono\" style=\"color:#1d4ed8;font-weight:600\">{}</span><div><b style=\"font-size:14px;color:var(--ink)\">{}</b><div style=\"font-size:13px;color:var(--body);margin-top:3px\">{}</div></div><span class=\"muted\" style=\"font-size:12.5px\">{}</span></div>",
        crate::ui::icon(rule_icon(&h.rule), 17, "#0a1033"), esc(&h.rule), esc(&h.title), esc(&h.detail), esc(&h.effect))).collect::<String>();
    let places = l.places.iter().map(|p| format!("<div style=\"padding:12px 0;border-top:1px solid var(--line2)\"><b style=\"font-size:13.5px;color:var(--ink);display:flex;align-items:center;gap:7px\">{}{}</b><div class=\"mono\" style=\"margin-top:4px;font-size:12px;word-break:break-all\">{}</div><div class=\"muted\" style=\"font-size:12px;margin-top:3px\">{}</div></div>",
        crate::ui::icon(crate::ui::place_icon(&p.kind), 16, "#0a1033"), esc(&p.kind), esc(&p.path), esc(&p.how))).collect::<String>();
    let body = format!(r#"<div class="meta" style="margin:0 0 10px"><a href="{back}">{back_label}</a> ›</div><div class="ph"><div><h1>{title}</h1><div class="meta">{what} · {pill} {fix}</div></div></div>
<p class="leadx">{action}</p>
<div style="display:flex;gap:20px;align-items:flex-start;flex-wrap:wrap;margin-top:26px"><div style="flex:999 1 520px;min-width:0">
<div class="c"><div class="row"><h2>Why it ranks here</h2><a href="/app/w/{v}/rules" style="font-size:13.5px;font-weight:600">Open the decision model →</a></div><div style="margin-top:10px">{hits}</div></div>
<div class="c" style="margin-top:20px"><h2>Verify the change</h2><p style="font-size:14px;line-height:1.6;color:var(--body);margin:10px 0 0">After the change, run the scan again with <span class="mono">--upload</span>. Rot8 marks the lock rotated when the new scan shows it on post-quantum.</p></div></div>
<div style="flex:1 1 300px;min-width:0"><div class="c"><h2>Seen in {np} place{s}</h2><div style="margin-top:8px">{places}</div></div>
<div class="c" style="margin-top:20px"><h2>Inputs to the decision</h2><div style="padding:12px 0;border-top:1px solid var(--line2);margin-top:8px"><div class="muted" style="font-size:12.5px">Must stay secret</div><b style="font-size:14px;color:var(--ink)">{years} years{assumed}</b></div>
<div style="padding:12px 0;border-top:1px solid var(--line2)"><div class="muted" style="font-size:12.5px">Planning year</div><b style="font-size:14px;color:var(--ink)">2030</b><div style="font-size:12.5px;color:var(--body)">NIST IR 8547 (draft)</div></div>
<div style="padding:12px 0;border-top:1px solid var(--line2)"><div class="muted" style="font-size:12.5px">Algorithm</div><b class="mono">{alg}</b></div></div></div></div>"#,
        v = ws.view, back = back, back_label = back_label, title = esc(&l.title), what = esc(&l.what), pill = pill(l.priority, if l.rank > 0 { Some(format!("Rotate now · #{}", l.rank)) } else { None }.as_deref()),
        fix = fix_tag(&l.fix), action = esc(&l.action), hits = hits, np = l.places.len(), s = if l.places.len() == 1 { "" } else { "s" }, places = places,
        years = l.data_years, assumed = if l.assumed { " (assumed, not answered)" } else { "" }, alg = esc(&l.algorithm));
    shell(ws, if back_label == "Locks" { "Locks" } else { "Scans" }, nlocks, nscans, &body).into_response()
}

pub async fn rules(State(db): State<Db>, Path(view): Path<String>) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let s = scans(&db, ws.id);
    let fired = |id: &str| s.first().map(|x| x.4.locks.iter().filter(|l| l.hits.iter().any(|h| h.rule == id)).count()).unwrap_or(0);
    let table = [("R1", "Internet-facing key exchange without hybrid post-quantum, data secret past 2030", "Rotate now"),
        ("R2", "Internet-facing key exchange without hybrid post-quantum, data secret until 2030 or less", "Next"),
        ("R4", "Root or intermediate CA on RSA or ECC, valid past 2030", "Rotate now · project"),
        ("R5", "RSA or ECC protecting stored data, or key agreement in code", "Next"),
        ("R6", "RSA or ECC signatures in code", "Later"), ("R7", "Short-lived tokens or certificate signatures on RSA or ECC", "Later"),
        ("R8", "Run by a platform or vendor you cannot configure", "Vendor · ask them"), ("R9", "Hybrid post-quantum key exchange already on", "Safe"),
        ("R10", "TLS 1.2 or older, or RSA key transport", "One level up · upgrade"),
        ("R11", "An image's TLS library cannot offer hybrid post-quantum key exchange (OpenSSL older than 3.5)", "Next · upgrade the base image"), ("M1", "Records how long the data must stay secret", "Raises or keeps"),
        ("F2", "The fix is a config change found in your repository", "Quick win"), ("S1", "A private key is committed to a repository", "Next")]
        .iter().map(|(id, when, then)| format!("<tr><td><span class=\"mono\" style=\"color:#1d4ed8;font-weight:600\">{id}</span></td><td style=\"font-size:14px;color:var(--text)\">{when}</td><td>{then}</td><td><b style=\"color:var(--ink)\">{}</b></td></tr>", fired(id))).collect::<String>();
    let body = format!(r#"<div class="ph"><div><h1>Decision model</h1><div class="meta">Rules 0.1 · deterministic · the same scan always gives the same answer</div></div></div>
<p class="leadx">Rotate now when the years the data must stay secret, plus the time the change takes, outlast the years left before 2030 (Mosca's inequality). Unanswered data lifetimes assume 10 years, the worst case.</p>
<section class="card"><div class="head"><h2>Rules</h2><p>Locks counts are from the latest scan.</p></div><div class="scroll"><table><thead><tr><th>Rule</th><th>When</th><th>Then</th><th>Locks</th></tr></thead><tbody>{table}</tbody></table></div></section>"#);
    shell(&ws, "Decision model", s.first().map(|x| x.4.locks.len()).unwrap_or(0), s.len(), &body).into_response()
}

pub async fn scan_list(State(db): State<Db>, State(live): State<crate::live::Live>, Path(view): Path<String>) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let s = scans(&db, ws.id);
    let v = &ws.view;
    let running = crate::live::running(&live, ws.id).map(|(id, t)| format!(
        "<a class=\"srow\" href=\"/app/w/{v}/live/{id}\"><span class=\"pill\" style=\"background:#eef4ff;color:#1d4ed8\">● Live</span><span><b>{}</b><small>Running now · open the live view</small></span><span></span><span class=\"muted\">→</span></a>", esc(&t))).unwrap_or_default();
    let rows = s.iter().map(|(id, at, target, score, r)| {
        let col = if *score >= 80 { "#067647" } else if *score >= 50 { "#b54708" } else { "#b42318" };
        let imgs = r.engines.iter().filter(|e| e.name.starts_with("rot8 image")).count();
        let repos = r.engines.iter().filter(|e| e.name.starts_with("rot8 file scan")).count();
        let scope = [if r.endpoints.is_empty() { String::new() } else { format!("{} endpoints", r.endpoints.len()) },
                     if repos > 0 { format!("{repos} repos") } else { String::new() }, if imgs > 0 { format!("{imgs} images") } else { String::new() }]
                     .into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · ");
        format!("<a class=\"srow\" href=\"/app/w/{v}/scan/{id}\"><b class=\"sc\" style=\"color:{col}\">{score}</b><span><b>{}</b><small>{} · {}</small></span>\
<span class=\"cnt\">{} now · {} next · {} later · {} vendor · {} safe<small>{} findings → {} locks</small></span><span class=\"muted\">→</span></a>",
            esc(target), esc(at), if scope.is_empty() { esc(&r.mode) } else { scope }, r.counts.now, r.counts.next, r.counts.later, r.counts.vendor, r.counts.safe, r.findings, r.locks.len())
    }).collect::<String>();
    let body = format!(r#"<style>.srow{{display:grid;grid-template-columns:64px minmax(0,1.4fr) minmax(0,1.2fr) 20px;gap:16px;align-items:center;padding:16px 20px;border-top:1px solid var(--line2);color:var(--text)}}
.srow:first-child{{border-top:0}}.srow:hover{{background:var(--ground)}}.srow b{{color:var(--ink);font-size:14.5px}}.srow small{{display:block;font-size:12.5px;color:var(--muted);margin-top:3px}}
.srow .sc{{font-family:'Inter Tight',Inter,sans-serif;font-size:26px;font-weight:600}}.srow .cnt{{font-size:13px;color:var(--body)}}
@media (max-width:720px){{.srow{{grid-template-columns:54px 1fr}}.srow .cnt,.srow>span:last-child{{display:none}}}}</style>
<div class="ph"><div><h1>Scans</h1><div class="meta">{n} uploaded · open any scan for its images, repositories, endpoints and locks</div></div><a class="btn dark" href="/app/w/{v}/upload">New scan</a></div>
<section class="card" style="overflow:hidden">{running}{rows}</section>"#, n = s.len());
    shell(&ws, "Scans", s.first().map(|x| x.4.locks.len()).unwrap_or(0), s.len(), &body).into_response()
}

/// One scan: its score, everything it looked at, and every lock, as it was at the time.
pub async fn scan_page(State(db): State<Db>, Path((view, sid)): Path<(String, i64)>) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let s = scans(&db, ws.id);
    let Some((_, at, target, _, r)) = s.iter().find(|x| x.0 == sid) else { return (StatusCode::NOT_FOUND, "No such scan").into_response() };
    let v = &ws.view;
    let c = &r.counts;
    let stats = [("Rotate now", c.now, "#b42318"), ("Next", c.next, "#b54708"), ("Later", c.later, "#475069"), ("Vendor", c.vendor, "#475069"), ("Safe", c.safe, "#067647")]
        .iter().map(|(n, k, col)| format!("<div class=\"stat\"><b style=\"color:{col}\">{k}</b><span>{n}</span></div>")).collect::<String>();
    let rows = r.locks.iter().enumerate().map(|(i, l)| format!(
        "<tr><td>{}</td><td class=\"name\"><b><a href=\"/app/w/{v}/scan/{sid}/lock/{i}\" style=\"color:var(--ink)\">{}</a></b><span>{}</span></td><td><span class=\"mono\">{}</span></td><td class=\"places\">{}</td><td>{}</td></tr>",
        pill(l.priority, if l.rank > 0 { Some(format!("Rotate now · #{}", l.rank)) } else { None }.as_deref()), esc(&l.title), esc(&l.what), esc(&l.algorithm),
        l.places.iter().take(2).map(|p| format!("<div title=\"{}\">{}<span class=\"mono\">{}</span></div>", esc(&p.kind), crate::ui::icon(crate::ui::place_icon(&p.kind), 14, "#606781"), esc(&p.path))).collect::<String>(),
        fix_tag(&l.fix))).collect::<String>();
    let body = format!(r#"<div class="meta" style="margin:0 0 10px"><a href="/app/w/{v}/scans">Scans</a> ›</div>
<div class="ph"><div><h1>{t}</h1><div class="meta">Scanned {at} · {mode}</div></div><div style="display:flex;gap:10px;flex-wrap:wrap"><a class="btn" href="/app/w/{v}/scan/{sid}/cbom">Download CBOM</a><a class="btn dark" href="/app/w/{v}/scan/{sid}/report" target="_blank" rel="noopener">Full report</a></div></div>
<section class="card sum">{ring}<div style="flex:1 1 320px;min-width:0"><div class="verdict">{verdict}</div><p class="lead">{locks} locks from {findings} findings.</p></div><div class="stats">{stats}</div></section>
{scanned}
<section class="card"><div class="head"><h2>Locks</h2><p>Open any lock for the rules that fired and where it was found.</p></div><div class="scroll"><table><thead><tr><th>Priority</th><th>Lock</th><th>Algorithm</th><th>Found in</th><th>Fix</th></tr></thead><tbody>{rows}</tbody></table></div></section>"#,
        t = esc(target), at = esc(at), mode = esc(&r.mode), ring = ring(r.score), locks = r.locks.len(), findings = r.findings, scanned = crate::report::scanned_table_with(r, true),
        verdict = if c.now > 0 { format!("{} to rotate now", if c.now == 1 { "1 lock".to_string() } else { format!("{} locks", c.now) }) } else { "Nothing to rotate now".into() });
    shell(&ws, "Scans", s.first().map(|x| x.4.locks.len()).unwrap_or(0), s.len(), &body).into_response()
}

pub async fn scan_report(State(db): State<Db>, Path((view, sid)): Path<(String, i64)>) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    match scans(&db, ws.id).into_iter().find(|x| x.0 == sid) {
        Some((_, _, _, _, r)) => Html(crate::report::html(&r, false)).into_response(),
        None => (StatusCode::NOT_FOUND, "No such scan").into_response(),
    }
}

pub async fn scan_cbom(State(db): State<Db>, Path((view, sid)): Path<(String, i64)>) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    match scans(&db, ws.id).into_iter().find(|x| x.0 == sid) {
        Some((_, _, _, _, r)) => ([("content-disposition", "attachment; filename=\"rot8-cbom.json\"")], Json(crate::report::cbom(&r))).into_response(),
        None => (StatusCode::NOT_FOUND, "No such scan").into_response(),
    }
}

pub async fn cbom(State(db): State<Db>, Path(view): Path<String>) -> Response {
    let Some(ws) = ws_by_view(&db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    match scans(&db, ws.id).first() {
        Some((_, _, _, _, r)) => ([("content-disposition", "attachment; filename=\"rot8-cbom.json\"")], Json(crate::report::cbom(r))).into_response(),
        None => (StatusCode::NOT_FOUND, "No scans yet").into_response(),
    }
}
