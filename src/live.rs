//! Server side of live scans: a run per scan, events stored in memory and pushed to browsers with
//! Server-Sent Events. The final report still arrives through /api/upload and becomes a normal scan.
use crate::dash::{auth_ws, page_shell, Db, Ws};
use crate::report::esc;
use axum::extract::{FromRef, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

pub struct Run {
    pub ws: i64,
    pub view: String,
    pub target: String,
    pub mode: String,
    pub started: String,
    pub events: Vec<String>,
    pub done: bool,
    pub tx: broadcast::Sender<String>,
}

pub type Live = Arc<Mutex<HashMap<String, Run>>>;

#[derive(Clone)]
pub struct DashState {
    pub db: Db,
    pub live: Live,
}

impl FromRef<DashState> for Db {
    fn from_ref(s: &DashState) -> Db { s.db.clone() }
}

impl FromRef<DashState> for Live {
    fn from_ref(s: &DashState) -> Live { s.live.clone() }
}

pub fn push(live: &Live, id: &str, mut ev: serde_json::Value) {
    let mut l = live.lock().unwrap();
    if let Some(r) = l.get_mut(id) {
        if let Some(o) = ev.as_object_mut() {
            let t = time::OffsetDateTime::now_utc();
            o.entry("at").or_insert(serde_json::json!(format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second())));
        }
        let s = ev.to_string();
        if ev.get("t").and_then(|t| t.as_str()) == Some("done") { r.done = true; }
        r.events.push(s.clone());
        let _ = r.tx.send(s);
    }
}

/// The run currently in progress for a workspace, if any: (run id, target).
pub fn running(live: &Live, ws: i64) -> Option<(String, String)> {
    live.lock().unwrap().iter().find(|(_, r)| r.ws == ws && !r.done).map(|(k, r)| (k.clone(), r.target.clone()))
}

#[derive(Deserialize)]
pub struct NewRun {
    target: String,
    mode: String,
}

pub async fn create(State(s): State<DashState>, headers: HeaderMap, Json(n): Json<NewRun>) -> Response {
    let Some((ws, view)) = auth_ws(&s.db, &headers) else { return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({"error": "unknown upload key"}))).into_response() };
    let id = hex::encode(rand::random::<[u8; 8]>());
    let (tx, _) = broadcast::channel(1024);
    let mut l = s.live.lock().unwrap();
    // keep memory bounded: drop finished runs beyond the newest 50
    if l.len() > 50 { let old: Vec<String> = l.iter().filter(|(_, r)| r.done).map(|(k, _)| k.clone()).take(l.len() - 50).collect(); for k in old { l.remove(&k); } }
    l.insert(id.clone(), Run { ws, view: view.clone(), target: n.target.chars().take(200).collect(), mode: n.mode.chars().take(20).collect(),
                               started: crate::now_string(), events: vec![], done: false, tx });
    Json(serde_json::json!({"run": id, "live": format!("/app/w/{view}/live/{id}")})).into_response()
}

pub async fn events(State(s): State<DashState>, Path(id): Path<String>, headers: HeaderMap, Json(evs): Json<Vec<serde_json::Value>>) -> Response {
    let Some((ws, _)) = auth_ws(&s.db, &headers) else { return StatusCode::UNAUTHORIZED.into_response() };
    if s.live.lock().unwrap().get(&id).map(|r| r.ws) != Some(ws) { return StatusCode::NOT_FOUND.into_response(); }
    for e in evs.into_iter().take(2000) { push(&s.live, &id, e); }
    StatusCode::NO_CONTENT.into_response()
}

pub async fn stream(State(s): State<DashState>, Path((view, id)): Path<(String, String)>) -> Response {
    let (replay, rx) = {
        let l = s.live.lock().unwrap();
        match l.get(&id) { Some(r) if r.view == view => (r.events.clone(), r.tx.subscribe()), _ => return StatusCode::NOT_FOUND.into_response() }
    };
    let replay = tokio_stream::iter(replay.into_iter().map(|e| Ok::<Event, Infallible>(Event::default().data(e))));
    let fresh = BroadcastStream::new(rx).filter_map(|m| m.ok().map(|e| Ok::<Event, Infallible>(Event::default().data(e))));
    Sse::new(replay.chain(fresh)).keep_alive(KeepAlive::default()).into_response()
}

const LIVE_CSS: &str = r#"
.dot{width:9px;height:9px;border-radius:50%;background:#2563eb;display:inline-block;animation:p 1.2s ease-in-out infinite}@keyframes p{50%{opacity:.25}}
.stages{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px;margin-top:24px}
.stage{background:#fff;border:1px solid var(--line);border-radius:14px;padding:14px 16px;font-size:13.5px;color:var(--muted)}
.stage b{display:block;font-size:14px;color:var(--muted);margin-bottom:4px}.stage.run{border-color:#2563eb}.stage.run b{color:#1d4ed8}.stage.ok b{color:#067647}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-top:20px}
.kpi{background:#fff;border:1px solid var(--line);border-radius:14px;padding:16px 18px}.kpi b{display:block;font-family:'Inter Tight',Inter,sans-serif;font-size:30px;font-weight:600;color:var(--ink);font-variant-numeric:tabular-nums}
.kpi span{font-size:13px;color:var(--body)}
.cols{display:flex;gap:20px;flex-wrap:wrap;margin-top:20px;align-items:flex-start}
.feed div{display:flex;gap:10px;padding:10px 0;border-top:1px solid var(--line2);font-size:13px;color:var(--body);animation:in .35s ease}
.feed time{font-family:'JetBrains Mono',monospace;font-size:11.5px;color:var(--muted);flex:none;width:58px}
tr.new{animation:in .35s ease}@keyframes in{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
.done{display:none}
"#;

pub async fn page(State(s): State<DashState>, Path((view, id)): Path<(String, String)>) -> Response {
    let Some(ws): Option<Ws> = crate::dash::ws_by_view(&s.db, &view) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let (target, started) = match s.live.lock().unwrap().get(&id) { Some(r) if r.view == view => (r.target.clone(), r.started.clone()), _ => return (StatusCode::NOT_FOUND, "No such scan").into_response() };
    let body = format!(r#"<style>{LIVE_CSS}</style>
<div class="ph"><div><div class="kicker" id="state"><span class="dot"></span>&nbsp; Scan running</div><h1>{t}</h1><div class="meta">Started {started} · times in UTC</div></div>
<a class="btn" href="/app/w/{v}">Overview</a></div>
<div class="stages"><div class="stage" id="s-discovery"><b>Discovery</b>Finding hostnames</div><div class="stage" id="s-endpoints"><b>Endpoints</b>Handshakes</div>
<div class="stage" id="s-repos"><b>Repositories</b>Files and code</div><div class="stage" id="s-images"><b>Images</b>Container images</div><div class="stage" id="s-rank"><b>Ranking</b>Decision model</div></div>
<div class="kpis"><div class="kpi"><b id="k-hosts">0</b><span>hosts found</span></div><div class="kpi"><b id="k-ep">0</b><span>endpoints checked</span></div>
<div class="kpi"><b id="k-pq" style="color:#067647">0</b><span>post-quantum ready</span></div><div class="kpi"><b id="k-classic" style="color:#b42318">0</b><span>classical only</span></div>
<div class="kpi"><b id="k-src">0</b><span>repos and images scanned</span></div><div class="kpi"><b id="k-find">0</b><span>findings so far</span></div></div>
<section class="card done" id="done" style="padding:28px 32px"><div style="display:flex;gap:32px;align-items:center;flex-wrap:wrap"><div id="ring"></div><div style="flex:1 1 320px"><div class="verdict">Scan complete</div>
<p class="lead" id="sum"></p><a class="btn dark" id="open" href="/app/w/{v}">Open the overview</a></div></div></section>
<div class="cols"><section class="card" style="flex:999 1 560px;min-width:0;margin-top:0"><div class="head"><h2>Endpoints</h2><p>Each row lands when its handshake finishes.</p></div>
<div class="scroll"><table style="min-width:640px"><thead><tr><th>Endpoint</th><th>Protocol</th><th>Key exchange</th><th>Served by</th><th>Result</th></tr></thead><tbody id="eps"></tbody></table></div></section>
<section class="c" style="flex:1 1 300px;min-width:0"><h2>Activity</h2><div class="feed" id="feed" style="margin-top:8px"></div></section></div>
<script>
const $=id=>document.getElementById(id), esc=s=>String(s??'').replace(/[&<>"]/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}}[c]));
const n={{hosts:0,ep:0,pq:0,classic:0,src:0,find:0}};
const bump=(k,by=1)=>{{n[k]+=by;$('k-'+k).textContent=n[k];}};
const stage=(id,st)=>{{const e=$('s-'+id);if(!e)return;e.classList.remove('run','ok');e.classList.add(st==='done'?'ok':'run');}};
let at='';
const feed=(txt)=>{{const d=document.createElement('div');d.innerHTML='<time>'+esc(at)+'</time><span>'+txt+'</span>';$('feed').prepend(d);}};
const pill=(c,t)=>'<span class="pill '+c+'">'+t+'</span>';
const es=new EventSource(location.pathname+'/events');
es.onmessage=m=>{{const e=JSON.parse(m.data);at=e.at||'';
 if(e.t==='stage'){{stage(e.id,e.status);if(e.label)feed(esc(e.label));}}
 else if(e.t==='hosts'){{n.hosts=e.count;$('k-hosts').textContent=e.count;feed('Found <b>'+e.count+'</b> public hostnames from '+e.candidates+' candidates');}}
 else if(e.t==='endpoint'){{bump('ep');const ok=!e.error;if(ok&&e.pq)bump('pq');else if(ok)bump('classic');
   const res=!ok?pill('later','No answer'):e.pq?pill('safe','✓ Post-quantum'):pill('now','Classical only');
   const tr=document.createElement('tr');tr.className='new';tr.innerHTML='<td class="name"><b>'+esc(e.host)+'</b><span>:'+e.port+'</span></td><td>'+esc(e.protocol||'—')+'</td><td><span class="mono'+(e.pq?' ok':'')+'">'+esc(e.kx||'—')+'</span></td><td>'+esc(e.provider||'own server')+'</td><td>'+res+'</td>';
   $('eps').prepend(tr);}}
 else if(e.t==='engine'){{bump('src');bump('find',e.findings||0);feed('<b>'+esc(e.name)+'</b> · '+esc(e.target)+': '+(e.status==='ok'?(e.findings||0)+' findings':esc(e.status)));}}
 else if(e.t==='done'){{['discovery','endpoints','repos','images','rank'].forEach(s=>{{const x=$('s-'+s);if(x.classList.contains('run'))stage(s,'done');}});stage('rank','done');
   $('state').innerHTML='✓&nbsp; Scan complete';$('done').style.display='block';$('ring').innerHTML=e.ring||'';
   $('sum').textContent=e.locks+' locks: '+e.counts.now+' rotate now, '+e.counts.next+' next, '+e.counts.later+' later, '+e.counts.vendor+' vendor, '+e.counts.safe+' safe.';
   if(e.dashboard)$('open').href=e.dashboard;feed('Scan complete · readiness <b>'+e.score+'</b>');es.close();}}
}};
</script>"#, t = esc(&target), v = view);
    page_shell(&s.db, &ws, "Scans", &body).into_response()
}
