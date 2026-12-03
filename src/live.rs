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
    pub started_ms: u128,
    pub events: Vec<String>,
    pub done: bool,
    pub tx: broadcast::Sender<String>,
}

pub type Live = Arc<Mutex<HashMap<String, Run>>>;

#[derive(Clone)]
pub struct DashState {
    pub db: Db,
    pub live: Live,
    pub config: Arc<crate::auth::Config>,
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

/// The run currently in progress for a workspace, if any: (run id, target). With several, the newest.
pub fn running(live: &Live, ws: i64) -> Option<(String, String)> {
    live.lock().unwrap().iter().filter(|(_, r)| r.ws == ws && !r.done).max_by(|a, b| a.1.started_ms.cmp(&b.1.started_ms).then_with(|| a.0.cmp(b.0)))
        .map(|(k, r)| (k.clone(), r.target.clone()))
}

/// Number fields the live page writes into HTML as they come.
const NUMERIC: [&str; 9] = ["count", "candidates", "files", "assets", "left_out", "findings", "mb", "score", "locks"];
/// Fields only the server writes (the done event after an upload); the live page renders them as HTML.
const SERVER_ONLY: [&str; 3] = ["ring", "top", "dashboard"];

/// An event as posted by the scanner, made safe for the live page: objects only, no server-only
/// fields, and number fields only when they are numbers.
fn sanitize(ev: serde_json::Value) -> Option<serde_json::Value> {
    let serde_json::Value::Object(mut o) = ev else { return None };
    for k in SERVER_ONLY { o.remove(k); }
    for k in NUMERIC { if o.get(k).is_some_and(|v| !v.is_number()) { o.remove(k); } }
    Some(serde_json::Value::Object(o))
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
    // keep memory bounded: drop the oldest finished runs beyond 50
    if l.len() > 50 {
        let mut old: Vec<(u128, String)> = l.iter().filter(|(_, r)| r.done).map(|(k, r)| (r.started_ms, k.clone())).collect();
        old.sort();
        let n = l.len() - 50;
        for (_, k) in old.into_iter().take(n) { l.remove(&k); }
    }
    l.insert(id.clone(), Run { ws, view: view.clone(), target: n.target.chars().take(200).collect(), mode: n.mode.chars().take(20).collect(),
                               started: crate::now_string(), started_ms: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
                               events: vec![], done: false, tx });
    Json(serde_json::json!({"run": id, "live": format!("/app/w/{view}/live/{id}")})).into_response()
}

pub async fn events(State(s): State<DashState>, Path(id): Path<String>, headers: HeaderMap, Json(evs): Json<Vec<serde_json::Value>>) -> Response {
    let Some((ws, _)) = auth_ws(&s.db, &headers) else { return StatusCode::UNAUTHORIZED.into_response() };
    if s.live.lock().unwrap().get(&id).map(|r| r.ws) != Some(ws) { return StatusCode::NOT_FOUND.into_response(); }
    for e in evs.into_iter().take(2000).filter_map(sanitize) { push(&s.live, &id, e); }
    StatusCode::NO_CONTENT.into_response()
}

pub async fn stream(State(s): State<DashState>, user: crate::auth::User, Path((view, id)): Path<(String, String)>) -> Response {
    if crate::dash::ws_for(&s.db, &view, &user).is_none() { return StatusCode::NOT_FOUND.into_response(); }
    let (replay, rx) = {
        let l = s.live.lock().unwrap();
        match l.get(&id) { Some(r) if r.view == view => (r.events.clone(), r.tx.subscribe()), _ => return StatusCode::NOT_FOUND.into_response() }
    };
    let replay = tokio_stream::iter(replay.into_iter().map(|e| Ok::<Event, Infallible>(Event::default().data(e))));
    let fresh = BroadcastStream::new(rx).filter_map(|m| m.ok().map(|e| Ok::<Event, Infallible>(Event::default().data(e))));
    Sse::new(replay.chain(fresh)).keep_alive(KeepAlive::default()).into_response()
}

const LIVE_CSS: &str = r#"
.lv-top{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;flex-wrap:wrap}
.lv-top h1{margin:6px 0 0;font-size:34px}
.state{display:inline-flex;align-items:center;gap:8px;height:30px;padding:0 12px;border-radius:999px;background:#eef4ff;color:#1d4ed8;font-size:13px;font-weight:600}
.state.ok{background:#ecfdf3;color:#067647}
.dot{width:8px;height:8px;border-radius:50%;background:currentColor;animation:p 1.2s ease-in-out infinite}@keyframes p{50%{opacity:.25}}
.timer{font-family:'JetBrains Mono',monospace;font-size:30px;font-weight:600;color:var(--ink);font-variant-numeric:tabular-nums;letter-spacing:-.02em;text-align:right}
.timer small{display:block;font-family:Inter,sans-serif;font-size:12px;font-weight:500;color:var(--muted);letter-spacing:0}
.hero{margin-top:22px;background:#fff;border:1px solid var(--line);border-radius:22px;padding:28px 30px 26px}
.track{position:relative;display:grid;grid-template-columns:repeat(var(--n),minmax(0,1fr));gap:0}
.track:before{content:"";position:absolute;left:calc(50% / var(--n));right:calc(50% / var(--n));top:15px;height:2px;background:var(--line2)}
.fill{position:absolute;left:calc(50% / var(--n));top:15px;height:2px;background:#079455;width:0;transition:width .6s ease}
.st{position:relative;text-align:center;padding:0 6px}
.node{width:32px;height:32px;border-radius:50%;margin:0 auto;display:flex;align-items:center;justify-content:center;background:#fff;border:2px solid #d5d9e4;color:#fff;font-size:15px;font-weight:700;position:relative;z-index:1}
.st.run .node{border-color:#2563eb;box-shadow:0 0 0 6px rgba(37,99,235,.12)}.st.run .node:after{content:"";width:10px;height:10px;border-radius:50%;background:#2563eb;animation:p 1.2s ease-in-out infinite}
.st.ok .node{background:#079455;border-color:#079455}
.st b{display:block;margin-top:10px;font-size:14px;color:var(--ink)}.st span{display:block;font-size:12.5px;color:var(--muted);margin-top:2px;font-variant-numeric:tabular-nums}
.st.todo b{color:var(--muted)}
.now{display:flex;align-items:center;gap:16px;margin-top:26px;padding-top:22px;border-top:1px solid var(--line2)}
.spin{width:22px;height:22px;flex:none;border-radius:50%;border:3px solid #dbe6ff;border-top-color:#2563eb;animation:r .9s linear infinite}@keyframes r{to{transform:rotate(360deg)}}
.now b{display:block;font-size:17px;color:var(--ink)}.now span{display:block;font-size:13.5px;color:var(--body);margin-top:2px}
.sec{margin-top:20px;background:#fff;border:1px solid var(--line);border-radius:20px;padding:22px 24px}
.sec-h{display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap}.sec-h h2{margin:0;font-family:'Inter Tight',Inter,sans-serif;font-size:18px;font-weight:600;color:var(--ink)}
.sec-h span{font-size:13px;color:var(--muted)}
.big{font-family:'Inter Tight',Inter,sans-serif;font-size:26px;font-weight:600;color:var(--ink);letter-spacing:-.02em;margin-top:14px}
.big em{font-style:normal;font-family:Inter,sans-serif;letter-spacing:0;color:var(--muted);font-weight:500;font-size:15px;margin-left:8px}
.sbar{display:flex;gap:2px;height:10px;margin-top:12px}.sbar div{border-radius:3px;transition:flex .4s ease}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px}
.chip{display:inline-flex;align-items:center;gap:7px;height:30px;padding:0 11px;border-radius:999px;background:var(--ground);border:1px solid var(--line);font-size:12.5px;color:var(--text);animation:in .35s ease}
.chip i{width:8px;height:8px;border-radius:50%;display:block}
.rows .r{display:grid;grid-template-columns:22px minmax(0,1.3fr) minmax(0,1.9fr) auto;gap:14px;align-items:center;padding:13px 0;border-top:1px solid var(--line2);animation:in .35s ease}
.rows .r:first-child{border-top:0}
.ic{width:18px;height:18px;border-radius:50%;border:2px solid #d5d9e4}.ic.run{border-color:#dbe6ff;border-top-color:#2563eb;animation:r .9s linear infinite}
.ic.ok{border:0;background:#079455;position:relative}.ic.ok:after{content:"";position:absolute;left:6px;top:3px;width:4px;height:8px;border:solid #fff;border-width:0 2px 2px 0;transform:rotate(45deg)}
.ic.bad{border:0;background:#d92d20}.ic.warn{border:0;background:#f79009}
.r .t{display:flex;gap:12px;align-items:center;min-width:0}.r .t .nm{font-family:'JetBrains Mono',monospace;font-size:13px;color:var(--ink);font-weight:600;overflow-wrap:anywhere;min-width:0}
.r .lg{display:flex;gap:6px;flex:none}.r .lgb{width:34px;height:34px;border-radius:9px;border:1px solid var(--line);background:#fff;display:flex;align-items:center;justify-content:center}
.chip img{margin-left:2px}.r .t small{display:block;font-family:Inter,sans-serif;font-weight:400;font-size:12px;color:var(--muted);margin-top:2px}
.r .d{font-size:13px;color:var(--body);line-height:1.45}.r .d b{color:var(--ink);font-weight:600}
.q{color:var(--muted);font-size:13px}
.doneb{display:none;margin-top:20px;background:var(--night);border-radius:22px;padding:30px 32px;color:#b9c3e0}
.doneb .verdict{color:#fff}.doneb .ringv b{color:#fff}.doneb .ringv span{color:#9fb0d8}
.tops{margin-top:18px;display:grid;gap:10px}.tops a{display:grid;grid-template-columns:auto minmax(0,1fr);gap:12px;align-items:center;padding:12px 14px;border-radius:12px;background:rgba(255,255,255,.06);color:#e6ebfa;font-size:13.5px}
.tops a b{color:#fff}
details.log{margin-top:20px}details.log summary{cursor:pointer;font-size:13.5px;font-weight:600;color:var(--blue)}
.logbox{margin-top:10px;background:#0b1230;border-radius:14px;padding:14px 16px;max-height:280px;overflow:auto;font-family:'JetBrains Mono',monospace;font-size:12.5px;line-height:1.7;color:#c3cbe6}
.logbox time{color:#6b7699;margin-right:10px}
@keyframes in{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
@media (max-width:720px){.track{grid-template-columns:repeat(2,minmax(0,1fr));row-gap:18px}.track:before,.fill{display:none}.rows .r{grid-template-columns:22px 1fr}.rows .r .d,.rows .r .p{grid-column:2}}
"#;

pub async fn page(State(s): State<DashState>, user: crate::auth::User, Path((view, id)): Path<(String, String)>) -> Response {
    let Some(ws): Option<Ws> = crate::dash::ws_for(&s.db, &view, &user) else { return (StatusCode::NOT_FOUND, "No such workspace").into_response() };
    let (target, started, started_ms) = match s.live.lock().unwrap().get(&id) { Some(r) if r.view == view => (r.target.clone(), r.started.clone(), r.started_ms), _ => return (StatusCode::NOT_FOUND, "No such scan").into_response() };
    let body = format!(r#"<style>{LIVE_CSS}</style>
<div class="lv-top"><div><span class="state" id="state"><span class="dot"></span>Scanning</span><h1>{t}</h1><div class="meta">Started {started}</div></div>
<div class="timer" id="timer">00:00<small>elapsed</small></div></div>
<section class="hero"><div class="track" id="track" style="--n:5"><div class="fill" id="fill"></div></div>
<div class="now" id="now"><div class="spin" aria-hidden="true"></div><div><b id="now-t">Starting the scanner</b><span id="now-s">Waiting for the first results</span></div></div></section>
<section class="doneb" id="done"><div style="display:flex;gap:30px;align-items:center;flex-wrap:wrap"><div id="ring"></div><div style="flex:1 1 360px;min-width:0">
<div class="verdict" id="d-title">Scan complete</div><p id="d-sum" style="margin:8px 0 0;font-size:15px;line-height:1.55"></p></div><a class="btn" id="d-open" href="/app/w/{v}" style="align-self:center">Open the overview →</a></div>
<div class="tops" id="d-tops"></div></section>
<section class="sec" id="sec-ep" style="display:none"><div class="sec-h"><h2>Public endpoints</h2><span id="ep-note"></span></div>
<div class="big" id="ep-big">0<em>checked</em></div><div class="sbar" id="ep-bar"></div><div class="chips" id="ep-chips"></div></section>
<section class="sec" id="sec-db" style="display:none"><div class="sec-h"><h2>Databases</h2><span id="db-note">TLS on each database connection</span></div><div class="rows" id="dbs"></div></section>
<section class="sec" id="sec-repo" style="display:none"><div class="sec-h"><h2>Repositories</h2><span id="repo-note"></span></div><div class="rows" id="repos"></div></section>
<section class="sec" id="sec-img" style="display:none"><div class="sec-h"><h2>Container images</h2><span id="img-note">TLS library and crypto assets in each image</span></div><div class="rows" id="imgs"></div></section>
<details class="log"><summary>Scanner log</summary><div class="logbox" id="log"></div></details>
<script>
const $=id=>document.getElementById(id), esc=s=>String(s??'').replace(/[&<>"]/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}}[c]));
const T0={started_ms}; let done=false, endAt=0, at='';
const fmt=ms=>{{const s=Math.max(0,Math.floor(ms/1000));return String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0');}};
setInterval(()=>{{if(!done)$('timer').firstChild.nodeValue=fmt(Date.now()-T0);}},500);
const STAGES={{discovery:'Discovery',endpoints:'Endpoints',dbs:'Databases',repos:'Repositories',images:'Images',rank:'Ranking'}};
let order=['discovery','endpoints','repos','images','rank'], st={{}}, startT={{}}, subT={{}};
const secs=hms=>{{const p=(hms||'0:0:0').split(':').map(Number);return p[0]*3600+p[1]*60+p[2];}};
function drawTrack(){{
  $('track').style.setProperty('--n',order.length);
  $('track').innerHTML='<div class="fill" id="fill"></div>'+order.map(k=>'<div class="st '+(st[k]||'todo')+'" id="st-'+k+'"><div class="node">'+(st[k]==='ok'?'✓':'')+'</div><b>'+STAGES[k]+'</b><span id="sub-'+k+'">'+(subT[k]||(st[k]==='ok'?'done':st[k]==='run'?'running':'waiting'))+'</span></div>').join('');
  const doneN=order.filter(k=>st[k]==='ok').length; $('fill').style.width='calc((100% - 100% / '+order.length+') * '+(Math.max(0,doneN-0)/(order.length-1)).toFixed(3)+')';
}}
const dur=d=>{{d=d<0?d+86400:d;return d<60?d+' s':Math.floor(d/60)+' min '+(d%60)+' s';}};
const setSub=(k,t)=>{{subT[k]=t;const el=$('sub-'+k);if(el)el.textContent=t;}};
function stage(k,s,e){{if(!STAGES[k])return;if(s==='start'){{st[k]='run';startT[k]=secs(e.at);}}else{{st[k]='ok';if(startT[k]!==undefined)subT[k]=dur(secs(e.at)-startT[k]);}}drawTrack();}}
drawTrack();
const log=(txt)=>{{const d=document.createElement('div');d.innerHTML='<time>'+esc(at)+'</time>'+txt;$('log').prepend(d);}};
// endpoints
let ep={{ok:0,bad:0,na:0}};
function epDraw(){{const n=ep.ok+ep.bad+ep.na;$('ep-big').innerHTML=ep.ok+' of '+n+'<em>offer post-quantum key exchange</em>';
  $('ep-bar').innerHTML=[['ok','#32a071'],['bad','#d92d20'],['na','#cfd4e2']].filter(([k])=>ep[k]).map(([k,c])=>'<div style="flex:'+ep[k]+' 1 0;background:'+c+'"></div>').join('');
  $('ep-note').textContent=(ep.bad?ep.bad+' classical only · ':'')+(ep.na?ep.na+' no answer':'');}}
// repos and images
const B=(n,s)=>n?'<img src="/assets/brands/'+n+'.svg" width="'+s+'" height="'+s+'" alt="" style="display:block;width:'+s+'px;height:'+s+'px;object-fit:contain">':'';
const imgLogo=n=>{{const b=n.split('/').pop().split(/[:@]/)[0].toLowerCase();const m=[['nginx','nginx'],['node','nodedotjs'],['python','python'],['redis','redis'],['postgres','postgresql'],['mongo','mongodb'],['alpine','alpinelinux'],['debian','debian'],['ubuntu','ubuntu'],['rust','rust']].find(([k])=>b.startsWith(k));return m?m[1]:'docker';}};
const osLogo=o=>{{o=(o||'').toLowerCase();return o.includes('alpine')?'alpinelinux':o.includes('debian')?'debian':o.includes('ubuntu')?'ubuntu':'';}};
const DBL={{PostgreSQL:'postgresql',MySQL:'mysql',Redis:'redis',MongoDB:'mongodb'}};
const PROV={{Cloudflare:'cloudflare',Vercel:'vercel',Netlify:'netlify',Fastly:'fastly',Akamai:'akamai',Heroku:'heroku','GitHub Pages':'github'}};
const logos=(arr)=>'<div class="lg">'+arr.filter(Boolean).map(n=>'<span class="lgb">'+B(n,20)+'</span>').join('')+'</div>';
const row=(id,cls,title,sub,detail,pill,lg)=>'<div class="r" id="'+id+'"><div class="ic '+cls+'"></div><div class="t">'+(lg||'')+'<div class="nm">'+title+(sub?'<small>'+sub+'</small>':'')+'</div></div><div class="d">'+detail+'</div><div class="p">'+(pill||'')+'</div></div>';
const repoLg=r=>logos([(r||'').includes('github.com')?'github':'git']);
const imgLg=(n,os)=>logos([imgLogo(n),osLogo(os)]);
const rid=s=>'x'+btoa(unescape(encodeURIComponent(s))).replace(/[^a-z0-9]/gi,'');
function put(box,id,html){{const old=$(id);if(old)old.outerHTML=html;else $(box).insertAdjacentHTML('beforeend',html);}}
let nrep=0,nrepDone=0,nimg=0,nimgDone=0,canDo=0,cannot=0;
const es=new EventSource(location.pathname+'/events');
es.onmessage=m=>{{const e=JSON.parse(m.data);at=e.at||at;
 if(e.t==='plan'){{order=['discovery','endpoints'].filter(k=>e.domain).concat((e.dbs||[]).length?['dbs']:[]).concat((e.repos||[]).length?['repos']:[]).concat((e.images||[]).length?['images']:[]).concat(['rank']);drawTrack();
   nrep=(e.repos||[]).length;nimg=(e.images||[]).length;
   if(e.domain)$('sec-ep').style.display='block';
   if((e.dbs||[]).length){{$('sec-db').style.display='block';(e.dbs||[]).forEach(d=>{{const id=rid(d.host+':'+d.port);put('dbs',id,row(id,'',esc(d.host+':'+d.port),esc(d.kind),'<span class="q">Queued</span>','',logos([DBL[d.kind]])));}});}}
   if(nrep){{$('sec-repo').style.display='block';(e.repos||[]).forEach(r=>put('repos',rid(r),row(rid(r),'',esc(r),'','<span class="q">Queued</span>','',repoLg(''))));}}
   if(nimg){{$('sec-img').style.display='block';(e.images||[]).forEach(r=>put('imgs',rid(r),row(rid(r),'',esc(r),'','<span class="q">Queued</span>','',imgLg(r,''))));}}}}
 else if(e.t==='now'){{$('now-t').textContent=e.text||'';$('now-s').textContent=e.sub||'';}}
 else if(e.t==='stage'){{stage(e.id,e.status,e);if(e.label)log(esc(e.label));}}
 else if(e.t==='hosts'){{$('sec-ep').style.display='block';$('ep-note').textContent=e.count+' hosts found from '+e.candidates+' candidate names';const el=$('sub-discovery');log('Found '+e.count+' public hostnames');}}
 else if(e.t==='endpoint'&&e.db){{const id=rid(e.host+':'+e.port);$('sec-db').style.display='block';
   let cls,pill,detail;
   if(e.error){{cls='warn';pill='<span class="pill later">No answer</span>';detail=esc(e.error);}}
   else if(e.plaintext){{cls='bad';pill='<span class="pill now">No TLS</span>';detail='<b>Accepts unencrypted connections</b>';}}
   else if(e.pq){{cls='ok';pill='<span class="pill safe">✓ Post-quantum</span>';detail='<b>'+esc(e.kx)+'</b> · '+esc(e.protocol);}}
   else{{cls='warn';pill='<span class="pill next">Classical TLS</span>';detail='<b>'+esc(e.kx)+'</b> · '+esc(e.protocol);}}
   put('dbs',id,row(id,cls,esc(e.host+':'+e.port),esc(e.db),detail,pill,logos([DBL[e.db]])));}}
 else if(e.t==='endpoint'){{const ok=!e.error;const k=!ok?'na':e.pq?'ok':'bad';ep[k]++;epDraw();
   const c=k==='ok'?'#32a071':k==='bad'?'#d92d20':'#cfd4e2';
   $('ep-chips').insertAdjacentHTML('beforeend','<span class="chip" title="'+esc((e.protocol||'')+' '+(e.kx||e.error||'')+' · '+(e.provider||'own server'))+'"><i style="background:'+c+'"></i>'+esc(e.host)+(PROV[e.provider]?B(PROV[e.provider],13):'')+'</span>');
   if(st.endpoints==='run')setSub('endpoints',(ep.ok+ep.bad+ep.na)+' checked');}}
 else if(e.t==='repo'){{const id=rid(e.target);
   if(e.status==='start'){{put('repos',id,row(id,'run',esc(e.target),'','<span class="q">Scanning files and code…</span>','',repoLg('')));if(st.repos==='run')setSub('repos',nrepDone+' of '+nrep);}}
   else{{nrepDone++;const f=e.findings||0;
     put('repos',id,row(id,f?'warn':'ok',esc(e.target),(e.files||0)+' files · '+(e.assets||0)+' crypto assets'+(e.left_out?' · '+e.left_out+' public CAs left out':''),
       (f?'<b>'+f+' finding'+(f>1?'s':'')+'</b>':'Nothing to rotate')+(e.remote?'<br><span class="q">'+esc(e.remote)+'</span>':''),f?'<span class="pill next">Review</span>':'<span class="pill safe">✓ Clean</span>',repoLg(e.remote)));
     if(st.repos==='run')setSub('repos',nrepDone+' of '+nrep);$('repo-note').textContent=nrepDone+' of '+nrep+' scanned';log('Scanned '+esc(e.target)+': '+f+' findings');}}}}
 else if(e.t==='image'){{const id=rid(e.target);
   if(e.status==='start'){{put('imgs',id,row(id,'run',esc(e.target),'','<span class="q">Reading from the registry…</span>','',imgLg(e.target,'')));if(st.images==='run')setSub('images',nimgDone+' of '+nimg);}}
   else{{nimgDone++;let cls,pill;
     if(e.error){{cls='bad';pill='<span class="pill now">Could not read</span>';}}
     else if(e.capable===true){{cls='ok';canDo++;pill='<span class="pill safe">✓ Post-quantum capable</span>';}}
     else if(e.capable===false){{cls='bad';cannot++;pill='<span class="pill now">Cannot do post-quantum</span>';}}
     else{{cls='warn';pill='<span class="pill later">Check runtime</span>';}}
     const sub=[e.os,e.mb?e.mb+' MB read':'',e.assets?e.assets+' crypto assets':'',e.left_out?e.left_out+' public CAs left out':''].filter(Boolean).join(' · ');
     const detail=e.error?'<b>Not read:</b> '+esc(e.error):(e.lib?'<b>'+esc(e.lib)+'</b><br>':'')+esc(e.summary||'')+(e.theia&&e.theia!=='ok'?'<br><span class="q">cbomkit-theia: '+esc(e.theia)+'</span>':'');
     put('imgs',id,row(id,cls,esc(e.target),esc(sub),detail,pill,imgLg(e.target,e.os)));
     if(st.images==='run')setSub('images',nimgDone+' of '+nimg);
     $('img-note').textContent=nimgDone+' of '+nimg+' read'+(cannot?' · '+cannot+' cannot do post-quantum':'')+(canDo?' · '+canDo+' capable':'');log('Read '+esc(e.target)+(e.lib?': '+esc(e.lib):''));}}}}
 else if(e.t==='engine'){{if(e.status!=='ok')log('<span style="color:#fdb022">'+esc(e.name)+' · '+esc(e.target)+': '+esc(e.status)+'</span>');}}
 else if(e.t==='done'){{done=true;order.forEach(k=>{{if(st[k]!=='ok')st[k]='ok';}});drawTrack();
   $('timer').firstChild.nodeValue=fmt(Date.now()-T0);$('state').className='state ok';$('state').innerHTML='✓ Scan complete';
   $('now').style.display='none';$('done').style.display='block';$('ring').innerHTML=e.ring||'';
   $('d-title').textContent=e.counts.now?e.counts.now+' lock'+(e.counts.now>1?'s':'')+' to rotate now':'Nothing to rotate now';
   $('d-sum').textContent=e.locks+' locks from '+e.findings+' findings: '+e.counts.now+' rotate now, '+e.counts.next+' next, '+e.counts.later+' later, '+e.counts.vendor+' vendor, '+e.counts.safe+' safe.';
   $('d-tops').innerHTML=(e.top||[]).map(l=>'<a href="'+e.dashboard+'/lock/'+l.i+'"><span class="pill '+l.cls+'">'+esc(l.prio)+'</span><span><b>'+esc(l.title)+'</b> · '+esc(l.action)+'</span></a>').join('');
   if(e.dashboard)$('d-open').href=e.dashboard;log('Scan complete · readiness '+e.score);es.close();}}
}};
</script>"#, t = esc(&target), v = view);
    page_shell(&s.db, &ws, "Scans", &body).into_response()
}

#[cfg(test)]
#[path = "tests/live.rs"]
mod suite;
