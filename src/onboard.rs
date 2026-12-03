//! First-run and agent pages: where a signed-in user lands, the "Get started" page with every way
//! to run the agent (CLI, Docker, Kubernetes, CI), agent keys for non-interactive runs, and the
//! files the agent is installed from (/install.sh, /kubernetes.yaml).
use crate::auth::{hash, now, workspaces_of, Config, User};
use crate::dash::{page_shell, ws_for, Db};
use crate::report::esc;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::{Form, Json};
use rusqlite::params;
use serde::Deserialize;
use std::sync::Arc;

pub const INSTALL_SH: &str = include_str!("../scripts/install.sh");
pub const K8S_YAML: &str = include_str!("../deploy/kubernetes/rot8.yaml");
pub const RELEASES: &str = "https://github.com/ini8labs/rot8/releases/latest/download";

/// /app: the user's workspace (created on first sign-in), or a list if they have several.
pub async fn home(State(db): State<Db>, user: User) -> Response {
    let mut wss = workspaces_of(&db, user.id);
    if wss.is_empty() {
        let name = if !user.name.is_empty() { format!("{}'s workspace", user.name.split_whitespace().next().unwrap_or(&user.name)) }
                   else { user.email.split('@').nth(1).unwrap_or("My workspace").to_string() };
        let ((_, stored), view) = (crate::dash::new_upload_key(), hex::encode(rand::random::<[u8; 16]>()));
        let c = db.lock().unwrap();
        c.execute("INSERT INTO workspaces (name, upload_key, view, created) VALUES (?1, ?2, ?3, ?4)", params![name, stored, view, crate::now_string()]).ok();
        let id = c.last_insert_rowid();
        c.execute("INSERT INTO members (ws, user_id, role) VALUES (?1, ?2, 'owner')", params![id, user.id]).ok();
        drop(c);
        wss = workspaces_of(&db, user.id);
    }
    if wss.len() == 1 {
        let (id, _, view) = &wss[0];
        let has_scans: i64 = db.lock().unwrap().query_row("SELECT count(*) FROM scans WHERE ws = ?1", params![id], |r| r.get(0)).unwrap_or(0);
        return Redirect::to(&if has_scans > 0 { format!("/app/w/{view}") } else { format!("/app/w/{view}/start") }).into_response();
    }
    let list = wss.iter().map(|(_, n, v)| format!(r#"<a class="srow" href="/app/w/{v}" style="grid-template-columns:1fr 20px"><span><b>{}</b></span><span class="muted">→</span></a>"#, esc(n))).collect::<String>();
    Html(format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Workspaces · Rot8</title><style>{}</style></head><body><main class="wrap" style="max-width:640px;padding-top:60px">
{}<h1 style="margin-top:30px">Your workspaces</h1><section class="card" style="overflow:hidden">{list}</section></main></body></html>"#,
        crate::report::CSS.to_string() + ".srow{display:grid;gap:16px;align-items:center;padding:16px 20px;border-top:1px solid var(--line2);color:var(--text)}.srow:hover{background:var(--ground)}",
        crate::report::logo(26))).into_response()
}

const START_CSS: &str = r#"
.steps{display:grid;gap:20px;margin-top:26px}
.step{background:#fff;border:1px solid var(--line);border-radius:20px;padding:24px 26px}
.step h2{margin:0;font-family:'Inter Tight',Inter,sans-serif;font-size:19px;font-weight:600;color:var(--ink);display:flex;align-items:center;gap:12px}
.step h2 i{width:28px;height:28px;border-radius:50%;background:var(--ink);color:#fff;font-style:normal;font-size:13px;display:flex;align-items:center;justify-content:center;flex:none}
.step p{margin:8px 0 0;font-size:14px;line-height:1.55;color:var(--body)}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin-top:18px}.tabs button{display:inline-flex;align-items:center;gap:8px;height:40px;padding:0 14px;border-radius:10px;border:1px solid var(--line);background:#fff;font:600 14px Inter,sans-serif;color:var(--text);cursor:pointer}
.tabs button[aria-selected=true]{background:var(--ink);border-color:var(--ink);color:#fff}
.pane{display:none;margin-top:18px}.pane.on{display:block}
.cmd2{position:relative;font-family:'JetBrains Mono',monospace;font-size:13px;line-height:1.7;background:#0b1230;color:#e6ebfa;border-radius:12px;padding:14px 48px 14px 16px;white-space:pre;overflow-x:auto;margin-top:10px}
.cmd2 button{position:absolute;right:8px;top:8px;height:30px;padding:0 10px;border-radius:8px;border:1px solid rgba(255,255,255,.18);background:transparent;color:#c3cbe6;font:600 12px Inter,sans-serif;cursor:pointer}
.dls{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin-top:12px}
.dl{display:flex;align-items:center;gap:10px;padding:12px 14px;border-radius:12px;border:1px solid var(--line);color:var(--ink);font-size:13.5px;font-weight:600}
.dl:hover{background:var(--ground)}.dl small{display:block;font-weight:400;color:var(--muted);font-size:12px}
.note{font-size:13px;color:var(--muted);margin-top:10px;line-height:1.5}
.wait{display:flex;align-items:center;gap:14px}.spin2{width:20px;height:20px;border-radius:50%;border:3px solid #dbe6ff;border-top-color:#2563eb;animation:r .9s linear infinite;flex:none}@keyframes r{to{transform:rotate(360deg)}}
.keybox{margin-top:12px;padding:14px 16px;border-radius:12px;background:#fffaeb;color:#b54708;font-size:13px}
"#;

fn cmd(c: &str) -> String {
    format!(r#"<div class="cmd2">{}<button type="button" onclick="navigator.clipboard.writeText(this.parentNode.dataset.c);this.textContent='Copied'" aria-label="Copy">Copy</button></div>"#, esc(c))
        .replacen("<div class=\"cmd2\">", &format!("<div class=\"cmd2\" data-c=\"{}\">", esc(c)), 1)
}

/// /app/w/{view}/start: every way to run the agent, and a live wait for the first scan.
pub async fn start(State(db): State<Db>, State(cfg): State<Arc<Config>>, user: User, Path(view): Path<String>) -> Response {
    let Some(ws) = ws_for(&db, &view, &user) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let b = &cfg.base_url;
    let ic = |n: &str| crate::ui::icon(n, 16, "currentColor");
    let dl = |file: &str, logo: &str, label: &str, sub: &str| format!(r#"<a class="dl" href="{RELEASES}/{file}">{}<span>{label}<small>{sub}</small></span></a>"#, crate::ui::brand(logo, 22, ""));
    let body = format!(r#"<style>{START_CSS}</style>
<div class="ph"><div><div class="kicker">Get started</div><h1>Connect your first agent</h1><div class="meta">Three steps, about two minutes. The agent runs on your side; only the inventory reaches {ws}.</div></div></div>
<div class="steps">
<section class="step"><h2><i>1</i>Choose where the agent runs</h2><p>Same scanner everywhere: endpoints, repositories, container images and databases.</p>
<div class="tabs" role="tablist">
<button role="tab" aria-selected="true" data-p="cli">{t1}Terminal</button><button role="tab" aria-selected="false" data-p="docker">{t2}Docker</button>
<button role="tab" aria-selected="false" data-p="k8s">{t3}Kubernetes</button><button role="tab" aria-selected="false" data-p="ci">{t4}CI pipeline</button></div>

<div class="pane on" id="p-cli"><p>Install on macOS or Linux:</p>{install}
<div class="dls">{d1}{d2}{d3}{d4}</div><p class="note">Or download a build and put <span class="mono">rot8</span> on your PATH. Windows: use Docker for now. Source and checksums: <a href="https://github.com/ini8labs/rot8/releases">GitHub releases</a>.</p>
<p style="margin-top:16px">Connect this machine (opens your browser to confirm):</p>{login}
<p style="margin-top:16px">Run a scan. It streams here live:</p>{scan}</div>

<div class="pane" id="p-docker"><p>No install. The container carries Rot8 and cbomkit-theia, and reads images straight from their registries (no Docker socket needed). Create an agent key in step 2, then:</p>
{docker}<p class="note">Mount the code you want scanned at <span class="mono">/scan</span> (read-only). Add <span class="mono">--db postgres://db.internal:5432</span> to check a database's TLS.</p></div>

<div class="pane" id="p-k8s"><p>Runs inside your cluster once a day and finds things on its own: the images of running pods, internal services, and databases (PostgreSQL, MySQL, Redis, MongoDB). It only <b>lists</b> pods and services; it reads no secrets.</p>
{k8s}<p class="note">Change the schedule or the domain in the manifest. Each run appears in Scans; open it while it runs to watch it live.</p></div>

<div class="pane" id="p-ci"><p>Scan every push. Add the agent key as a repository secret called <span class="mono">ROT8_KEY</span>, then add this step (GitHub Actions shown; any CI with a shell works):</p>
{ci}</div></section>

<section class="step"><h2><i>2</i>Agent keys <span class="muted" style="font-weight:500;font-size:13px;margin-left:4px">for Docker, Kubernetes and CI</span></h2>
<p>The terminal connects with <span class="mono">rot8 login</span>, so it needs no key. Containers and pipelines can't open a browser; give them a key instead. Keys are shown once and can be revoked any time on the <a href="/app/w/{v}/agents">Agents</a> page.</p>
<form method="post" action="/app/w/{v}/agents/new" style="display:flex;gap:10px;flex-wrap:wrap;margin-top:14px"><input name="label" required maxlength="60" placeholder="Name it, e.g. prod-cluster" style="flex:1 1 260px;height:44px;border-radius:11px;border:1px solid var(--line);padding:0 14px;font:14px Inter,sans-serif">
<button class="btn dark" type="submit" style="height:44px">{key}Create an agent key</button></form></section>

<section class="step"><h2><i>3</i>Your first scan</h2><div class="wait" id="wait" style="margin-top:14px"><div class="spin2"></div><div><b style="color:var(--ink)">Waiting for a scan…</b><p style="margin:2px 0 0">This page opens the live view as soon as an agent starts scanning.</p></div></div></section>
</div>
<script>
document.querySelectorAll('.tabs button').forEach(t=>t.onclick=()=>{{document.querySelectorAll('.tabs button').forEach(x=>x.setAttribute('aria-selected',x===t));
 document.querySelectorAll('.pane').forEach(p=>p.classList.toggle('on',p.id==='p-'+t.dataset.p));}});
const poll=()=>fetch('/app/w/{v}/status').then(r=>r.json()).then(s=>{{if(s.live)location.href=s.live;else if(s.scans>0&&!s.seen)document.getElementById('wait').innerHTML='<div><b style="color:var(--ink)">'+s.scans+' scan'+(s.scans>1?'s':'')+' uploaded.</b> <a href="/app/w/{v}">Open the overview →</a></div>';}}).catch(()=>{{}});
setInterval(poll,3000);poll();
</script>"#,
        ws = esc(&ws.name), v = ws.view, t1 = ic("hard-drive"), t2 = crate::ui::brand("docker", 16, ""), t3 = crate::ui::brand("kubernetes", 16, ""), t4 = ic("git-branch"), key = ic("key-round"),
        install = cmd(&format!("curl -fsSL {b}/install.sh | sh")),
        d1 = dl("rot8-aarch64-apple-darwin.tar.gz", "github", "macOS · Apple silicon", "M1, M2, M3, M4"),
        d2 = dl("rot8-x86_64-apple-darwin.tar.gz", "github", "macOS · Intel", "x86_64"),
        d3 = dl("rot8-x86_64-unknown-linux-gnu.tar.gz", "github", "Linux · x86_64", "glibc 2.35+"),
        d4 = dl("rot8-aarch64-unknown-linux-gnu.tar.gz", "github", "Linux · arm64", "Graviton, Ampere"),
        login = cmd(&format!("rot8 login --url {b}")),
        scan = cmd("rot8 scan --domain yourcompany.com --repos ./code --images nginx:1.27"),
        docker = cmd(&format!("docker run --rm \\\n  -e ROT8_URL={b} -e ROT8_KEY=r8k_your_agent_key \\\n  -v \"$PWD:/scan:ro\" \\\n  ghcr.io/ini8labs/rot8 scan --domain yourcompany.com --repos /scan")),
        k8s = cmd(&format!("kubectl create namespace rot8\nkubectl -n rot8 create secret generic rot8 --from-literal=key=r8k_your_agent_key\nkubectl apply -f {b}/kubernetes.yaml")),
        ci = cmd(&format!("- name: Rot8 post-quantum scan\n  run: |\n    curl -fsSL {b}/install.sh | sh\n    rot8 scan --repos .\n  env:\n    ROT8_URL: {b}\n    ROT8_KEY: ${{{{ secrets.ROT8_KEY }}}}")));
    page_shell(&db, &ws, "Get started", &body).into_response()
}

/// /app/w/{view}/status: for the waiting page (a live run to jump to, how many scans so far).
pub async fn status(State(db): State<Db>, State(live): State<crate::live::Live>, user: User, Path(view): Path<String>) -> Response {
    let Some(ws) = ws_for(&db, &view, &user) else { return StatusCode::NOT_FOUND.into_response() };
    let scans: i64 = db.lock().unwrap().query_row("SELECT count(*) FROM scans WHERE ws = ?1", params![ws.id], |r| r.get(0)).unwrap_or(0);
    let live = crate::live::running(&live, ws.id).map(|(id, _)| format!("/app/w/{view}/live/{id}"));
    Json(serde_json::json!({"scans": scans, "live": live})).into_response()
}

#[derive(Deserialize)]
pub struct NewKey {
    label: String,
}

pub async fn key_new(State(db): State<Db>, State(cfg): State<Arc<Config>>, user: User, headers: HeaderMap, Path(view): Path<String>, Form(f): Form<NewKey>) -> Response {
    if !crate::auth::same_origin(&cfg, &headers) { return StatusCode::FORBIDDEN.into_response(); }
    let Some(ws) = ws_for(&db, &view, &user) else { return StatusCode::NOT_FOUND.into_response() };
    let label: String = f.label.trim().chars().filter(|c| !c.is_control()).take(60).collect();
    let key = format!("r8k_{}", hex::encode(rand::random::<[u8; 16]>()));
    db.lock().unwrap().execute("INSERT INTO keys (key_hash, ws, label, created) VALUES (?1, ?2, ?3, ?4)", params![hash(&key), ws.id, if label.is_empty() { "agent".to_string() } else { label.clone() }, now()]).ok();
    agents_page(&db, &ws, Some((label, key))).into_response()
}

pub async fn agents(State(db): State<Db>, user: User, Path(view): Path<String>) -> Response {
    let Some(ws) = ws_for(&db, &view, &user) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    agents_page(&db, &ws, None).into_response()
}

#[derive(Deserialize)]
pub struct Revoke {
    id: String,
}

pub async fn key_revoke(State(db): State<Db>, State(cfg): State<Arc<Config>>, user: User, headers: HeaderMap, Path(view): Path<String>, Form(f): Form<Revoke>) -> Response {
    if !crate::auth::same_origin(&cfg, &headers) { return StatusCode::FORBIDDEN.into_response(); }
    let Some(ws) = ws_for(&db, &view, &user) else { return StatusCode::NOT_FOUND.into_response() };
    db.lock().unwrap().execute("DELETE FROM keys WHERE ws = ?1 AND substr(key_hash, 1, 12) = ?2", params![ws.id, f.id]).ok();
    Redirect::to(&format!("/app/w/{view}/agents")).into_response()
}

/// How long ago, for the agents table: "just now", minutes up to two hours, hours up to two days, then days.
fn ago(d: i64) -> String {
    if d < 120 { "just now".to_string() } else if d < 7200 { format!("{} min ago", d / 60) } else if d < 172800 { format!("{} h ago", d / 3600) } else { format!("{} days ago", d / 86400) }
}

fn agents_page(db: &Db, ws: &crate::dash::Ws, fresh: Option<(String, String)>) -> Html<String> {
    let rows: Vec<(String, String, i64, Option<i64>)> = {
        let c = db.lock().unwrap();
        let mut st = c.prepare("SELECT substr(key_hash, 1, 12), label, created, last_used FROM keys WHERE ws = ?1 ORDER BY created DESC").unwrap();
        st.query_map(params![ws.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap().filter_map(|x| x.ok()).collect()
    };
    let since = |t: i64| ago(now() - t);
    let list = rows.iter().map(|(id, label, created, used)| format!(
        r#"<tr><td class="name"><b>{}</b><span>created {}</span></td><td>{}</td><td><form method="post" action="/app/w/{v}/agents/revoke"><input type="hidden" name="id" value="{id}"><button class="btn" type="submit" style="height:32px">Revoke</button></form></td></tr>"#,
        esc(label), since(*created), used.map(since).map(|s| format!("last used {s}")).unwrap_or_else(|| "never used".into()), v = ws.view)).collect::<String>();
    let fresh = fresh.map(|(l, k)| format!(r#"<div class="keybox"><b>Agent key for {}</b>, shown once. Copy it now:{}</div>"#, esc(&l), cmd(&k))).unwrap_or_default();
    page_shell(db, ws, "Agents", &format!(r#"<style>{START_CSS}</style><div class="ph"><div><h1>Agents</h1><div class="meta">Machines connected with rot8 login and keys for Docker, Kubernetes and CI</div></div><a class="btn dark" href="/app/w/{v}/start">Add an agent</a></div>
{fresh}<section class="card"><div class="scroll"><table><thead><tr><th>Agent</th><th>Activity</th><th></th></tr></thead><tbody>{list}</tbody></table></div>
{empty}</section>"#, v = ws.view, empty = if rows.is_empty() { r#"<p class="note" style="padding:0 24px 20px">No agents yet.</p>"# } else { "" }))
}

pub async fn install_sh(State(cfg): State<Arc<Config>>) -> Response {
    ([(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")], INSTALL_SH.replace("__ROT8_URL__", &cfg.base_url)).into_response()
}

pub async fn k8s_yaml(State(cfg): State<Arc<Config>>) -> Response {
    ([(header::CONTENT_TYPE, "application/yaml; charset=utf-8")], K8S_YAML.replace("__ROT8_URL__", &cfg.base_url)).into_response()
}

#[cfg(test)]
#[path = "tests/onboard.rs"]
mod suite;
