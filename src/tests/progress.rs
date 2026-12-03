//! Tests for `progress` (a child module of it, so private items are reachable via `super::`).
//!
//! Two kinds of tests live here: the batching pump and the dashboard handshake, and a contract
//! between the events the scanner sends (src/main.rs, src/dash.rs) and what reads them: the live
//! page script (src/live.rs) and the terminal (src/term.rs). The contract tests read those files'
//! source, so renaming a field on one side without the other fails here.
#![allow(unused_imports)]
use super::*;
use crate::testkit::TestApp;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use tokio::time::timeout;

const MAIN: &str = include_str!("../main.rs");
const DASH: &str = include_str!("../dash.rs");
const PROGRESS: &str = include_str!("../progress.rs");
const LIVE: &str = include_str!("../live.rs");
const TERM: &str = include_str!("../term.rs");

const T: Duration = Duration::from_secs(5);

fn ev(t: &str, text: &str) -> Value { json!({"t": t, "text": text}) }
fn end() -> Value { json!({"t": "_end"}) }

// ------------------------------------------------------------------ take_end

#[test]
fn take_end_removes_every_end_marker_and_keeps_the_order() {
    let mut b = vec![ev("now", "a"), end(), ev("now", "b"), end(), ev("stage", "c")];
    assert!(take_end(&mut b));
    assert_eq!(b, vec![ev("now", "a"), ev("now", "b"), ev("stage", "c")]);
}

#[test]
fn take_end_without_a_marker_changes_nothing() {
    let mut b = vec![ev("now", "a"), json!({"t": "end"}), json!({"no_t": "_end"}), json!("_end"), Value::Null];
    let before = b.clone();
    assert!(!take_end(&mut b));
    assert_eq!(b, before);
    let mut empty = vec![];
    assert!(!take_end(&mut empty));
}

// ------------------------------------------------------------------ pump

/// Runs the pump over events that are all queued before it starts; returns the batches it posted.
/// The sender stays open, so the pump has to stop on the end marker by itself.
async fn pump_all(events: Vec<Value>, window: Duration) -> Vec<Vec<Value>> {
    let (tx, rx) = unbounded_channel();
    for e in events { tx.send(e).unwrap(); }
    let got = Arc::new(Mutex::new(vec![]));
    let g = got.clone();
    timeout(T, pump(rx, window, move |b| { g.lock().unwrap().push(b); async {} })).await.expect("the pump stops after the end marker");
    drop(tx);
    got.lock().unwrap().clone()
}

#[tokio::test]
async fn pump_sends_queued_events_in_one_batch_in_order_without_the_end_marker() {
    let events = vec![ev("plan", "1"), ev("stage", "2"), ev("now", "3"), ev("endpoint", "4")];
    let mut all = events.clone();
    all.push(end());
    assert_eq!(pump_all(all, Duration::from_millis(5)).await, vec![events]);
}

#[tokio::test]
async fn pump_with_only_the_end_marker_sends_nothing() {
    assert_eq!(pump_all(vec![end()], Duration::from_millis(5)).await, Vec::<Vec<Value>>::new());
}

#[tokio::test]
async fn pump_still_sends_events_queued_behind_the_end_marker_then_stops() {
    let got = pump_all(vec![ev("now", "a"), end(), ev("now", "late")], Duration::from_millis(5)).await;
    assert_eq!(got, vec![vec![ev("now", "a"), ev("now", "late")]]);
}

#[tokio::test]
async fn pump_stops_when_every_sender_is_gone() {
    let (tx, rx) = unbounded_channel::<Value>();
    tx.send(ev("now", "a")).unwrap();
    drop(tx);
    let got = Arc::new(Mutex::new(vec![]));
    let g = got.clone();
    timeout(T, pump(rx, Duration::from_millis(5), move |b| { g.lock().unwrap().push(b); async {} })).await.expect("the pump stops when the channel closes");
    assert_eq!(*got.lock().unwrap(), vec![vec![ev("now", "a")]]);
}

#[tokio::test]
async fn pump_starts_a_new_batch_for_events_after_a_send() {
    let (tx, rx) = unbounded_channel();
    let (btx, mut brx) = unbounded_channel::<Vec<Value>>();
    let task = tokio::spawn(pump(rx, Duration::from_millis(10), move |b| { let btx = btx.clone(); async move { btx.send(b).unwrap(); } }));
    tx.send(ev("now", "1")).unwrap();
    assert_eq!(timeout(T, brx.recv()).await.unwrap().unwrap(), vec![ev("now", "1")]);
    tx.send(ev("now", "2")).unwrap();
    tx.send(ev("now", "3")).unwrap();
    tx.send(end()).unwrap();
    assert_eq!(timeout(T, brx.recv()).await.unwrap().unwrap(), vec![ev("now", "2"), ev("now", "3")]);
    timeout(T, task).await.unwrap().unwrap();
    assert!(brx.try_recv().is_err(), "nothing after the end marker");
}

#[tokio::test]
async fn pump_waits_the_window_after_the_first_event_before_sending() {
    let (tx, rx) = unbounded_channel();
    let started = std::time::Instant::now();
    tx.send(ev("now", "1")).unwrap();
    tx.send(end()).unwrap();
    let at = Arc::new(Mutex::new(None));
    let a = at.clone();
    timeout(T, pump(rx, Duration::from_millis(60), move |_| { *a.lock().unwrap() = Some(started.elapsed()); async {} })).await.unwrap();
    let waited = at.lock().unwrap().expect("one batch");
    assert!(waited >= Duration::from_millis(60), "sent after {waited:?}");
}

// ------------------------------------------------------------------ the dashboard handshake, against the real web app on loopback

/// The whole web app on 127.0.0.1 (port chosen by the OS), with a workspace: (app, base URL, upload key, view, server task).
async fn served() -> (TestApp, String, String, String, tokio::task::JoinHandle<()>) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let t = TestApp::new();
    let (uid, _) = t.user("agent@example.com");
    let (_, key, view) = t.workspace(uid, "Live test");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = t.router.clone();
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (t, base, key, view, server)
}

fn client() -> reqwest::Client {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    reqwest::Client::builder().no_proxy().timeout(T).build().unwrap()
}

#[tokio::test]
async fn open_run_creates_a_live_run_and_links_to_its_page() {
    let (t, base, key, view, server) = served().await;
    let (run, link) = timeout(T, open_run(&client(), &base, &key, "example.com", "scan")).await.unwrap().expect("a run");
    assert_eq!(run.len(), 16);
    assert!(run.chars().all(|c| c.is_ascii_hexdigit()), "{run}");
    assert_eq!(link, format!("{base}/app/w/{view}/live/{run}"));
    {
        let live = t.state.live.lock().unwrap();
        let r = live.get(&run).expect("the dashboard knows the run");
        assert_eq!((r.target.as_str(), r.mode.as_str(), r.view.as_str(), r.done), ("example.com", "scan", view.as_str(), false));
    }
    server.abort();
}

#[tokio::test]
async fn open_run_gives_up_on_a_wrong_key() {
    let (t, base, _, _, server) = served().await;
    assert_eq!(timeout(T, open_run(&client(), &base, "r8k_not_a_key", "example.com", "scan")).await.unwrap(), None);
    assert!(t.state.live.lock().unwrap().is_empty());
    server.abort();
}

#[tokio::test]
async fn open_run_gives_up_when_nothing_listens() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    assert_eq!(timeout(T, open_run(&client(), &base, "k", "example.com", "scan")).await.unwrap(), None);
}

#[tokio::test]
async fn open_run_gives_up_on_answers_that_are_not_a_run() {
    let app = axum::Router::new()
        .route("/text/api/runs", axum::routing::post(|| async { "hello" }))
        .route("/partial/api/runs", axum::routing::post(|| async { axum::Json(json!({"run": "abc"})) }))
        .route("/wrongtype/api/runs", axum::routing::post(|| async { axum::Json(json!({"run": 7, "live": "/x"})) }))
        .route("/ok/api/runs", axum::routing::post(|| async { axum::Json(json!({"run": "abc", "live": "/app/w/v/live/abc"})) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = client();
    for p in ["text", "partial", "wrongtype", "missing"] {
        assert_eq!(timeout(T, open_run(&c, &format!("{base}/{p}"), "k", "t", "scan")).await.unwrap(), None, "{p}");
    }
    let ok = timeout(T, open_run(&c, &format!("{base}/ok"), "k", "t", "scan")).await.unwrap();
    assert_eq!(ok, Some(("abc".to_string(), format!("{base}/ok/app/w/v/live/abc"))));
    server.abort();
}

#[tokio::test]
async fn batched_events_reach_the_live_run_in_order_with_a_time_and_without_the_end_marker() {
    let (t, base, key, _, server) = served().await;
    let c = client();
    let (run, _) = timeout(T, open_run(&c, &base, &key, "example.com", "scan")).await.unwrap().unwrap();
    let sent = vec![
        json!({"t": "stage", "id": "discovery", "status": "start", "label": "Finding public hostnames for example.com"}),
        json!({"t": "hosts", "count": 2, "candidates": 40}),
        json!({"t": "endpoint", "host": "api.example.com", "port": 443, "protocol": "TLS 1.3", "kx": "X25519", "pq": false, "provider": null, "error": null}),
    ];
    let (tx, rx) = unbounded_channel();
    for e in &sent { tx.send(e.clone()).unwrap(); }
    tx.send(end()).unwrap();
    let (url, k) = (format!("{base}/api/runs/{run}/events"), key.clone());
    let statuses = Arc::new(Mutex::new(vec![]));
    let st = statuses.clone();
    timeout(T, pump(rx, Duration::from_millis(5), move |batch| {
        let req = c.post(&url).bearer_auth(&k).json(&batch);
        let st = st.clone();
        async move { let status = req.send().await.map(|r| r.status().as_u16()).unwrap_or(0); st.lock().unwrap().push(status); }
    })).await.unwrap();
    assert_eq!(*statuses.lock().unwrap(), vec![204], "one batch, accepted");
    let stored: Vec<Value> = t.state.live.lock().unwrap()[&run].events.iter().map(|s| serde_json::from_str(s).unwrap()).collect();
    assert_eq!(stored.len(), sent.len());
    for (got, want) in stored.iter().zip(&sent) {
        let at = got["at"].as_str().expect("the dashboard stamps each event");
        assert!(at.len() == 8 && at.as_bytes()[2] == b':' && at.as_bytes()[5] == b':', "{at}");
        let mut g = got.clone();
        g.as_object_mut().unwrap().remove("at");
        assert_eq!(&g, want);
    }
    server.abort();
}

// ------------------------------------------------------------------ contract: what is sent, and what reads it

#[derive(Debug, Clone, PartialEq)]
enum Tok { Str(String), Open, Close, Colon, Comma, Other }

/// Rust tokens from `src[start..]` (which starts with a bracket) until that bracket closes. String,
/// raw string and char literals are read whole, so braces inside them do not count.
fn tokens(src: &str, start: usize) -> Vec<Tok> {
    let b: Vec<char> = src[start..].chars().collect();
    let (mut out, mut depth, mut i) = (vec![], 0i32, 0usize);
    while i < b.len() {
        let c = b[i];
        let prev_ident = i > 0 && (b[i - 1].is_alphanumeric() || b[i - 1] == '_');
        match c {
            '"' => {
                let mut s = String::new();
                i += 1;
                while b[i] != '"' { if b[i] == '\\' { s.push(b[i]); i += 1; } s.push(b[i]); i += 1; }
                out.push(Tok::Str(s));
            }
            'r' if !prev_ident && matches!(b.get(i + 1), Some('"') | Some('#')) => {
                let mut j = i + 1;
                while b[j] == '#' { j += 1; }
                let hashes = j - i - 1;
                let close: String = std::iter::once('"').chain(std::iter::repeat_n('#', hashes)).collect();
                let rest: String = b[j + 1..].iter().collect();
                let n = rest.find(&close).unwrap();
                out.push(Tok::Str(rest[..n].to_string()));
                i = j + 1 + rest[..n].chars().count() + close.chars().count() - 1;
            }
            '\'' if b.get(i + 1) == Some(&'\\') => { i += 2; while b[i] != '\'' { i += 1; } out.push(Tok::Other); }
            '\'' if b.get(i + 2) == Some(&'\'') => { i += 2; out.push(Tok::Other); }
            '/' if b.get(i + 1) == Some(&'/') => { while i < b.len() && b[i] != '\n' { i += 1; } }
            '{' | '[' | '(' => { depth += 1; out.push(Tok::Open); }
            '}' | ']' | ')' => { depth -= 1; out.push(Tok::Close); if depth == 0 { break; } }
            ':' if b.get(i + 1) == Some(&':') => { i += 1; out.push(Tok::Other); }
            ':' => out.push(Tok::Colon),
            ',' => out.push(Tok::Comma),
            c if c.is_whitespace() => {}
            _ => out.push(Tok::Other),
        }
        i += 1;
    }
    out
}

/// One `json!({"t": "<kind>", ...})` in the source: its top-level keys, the keys of objects inside
/// each value, and values that are plain string literals.
#[derive(Debug, Default)]
struct Emit { kind: String, keys: BTreeSet<String>, nested: BTreeMap<String, BTreeSet<String>>, literal: BTreeMap<String, String> }

fn emitters(src: &str) -> Vec<Emit> {
    let mut out = vec![];
    for (i, _) in src.match_indices("json!(") {
        let after = &src[i + 6..];
        let ws = after.len() - after.trim_start().len();
        if !after.trim_start().starts_with('{') { continue; }
        let toks = tokens(src, i + 6 + ws);
        let mut fields: Vec<(String, Vec<Tok>)> = vec![];
        let (mut depth, mut key, mut j) = (1, None::<(String, usize)>, 1);
        while j < toks.len() {
            match &toks[j] {
                Tok::Open => depth += 1,
                Tok::Close => { depth -= 1; if depth == 0 { if let Some((k, s)) = key.take() { fields.push((k, toks[s..j].to_vec())); } break; } }
                Tok::Comma if depth == 1 => { if let Some((k, s)) = key.take() { fields.push((k, toks[s..j].to_vec())); } }
                Tok::Str(s) if depth == 1 && key.is_none() && toks.get(j + 1) == Some(&Tok::Colon) => { key = Some((s.clone(), j + 2)); j += 1; }
                _ => {}
            }
            j += 1;
        }
        let Some((_, t)) = fields.iter().find(|(k, _)| k == "t") else { continue };
        let Some(Tok::Str(kind)) = t.first() else { continue };
        let mut e = Emit { kind: kind.clone(), ..Default::default() };
        for (k, v) in &fields {
            e.keys.insert(k.clone());
            let inner: BTreeSet<String> = v.windows(2).filter_map(|w| match (&w[0], &w[1]) { (Tok::Str(s), Tok::Colon) => Some(s.clone()), _ => None }).collect();
            if !inner.is_empty() { e.nested.insert(k.clone(), inner); }
            if let [Tok::Str(s)] = v.as_slice() { e.literal.insert(k.clone(), s.clone()); }
        }
        out.push(e);
    }
    out
}

/// Every event any module sends (the scanner in main.rs, image reading, the dashboard's "done"),
/// read from every source file but this one's parent, whose only event is the internal end marker.
fn sent() -> Vec<Emit> {
    let mut v = vec![];
    for e in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_none_or(|x| x != "rs") || p.ends_with("progress.rs") || p.ends_with("testkit.rs") { continue; }
        v.extend(emitters(&std::fs::read_to_string(&p).unwrap()));
    }
    assert!(v.len() >= 25, "found only {} events: the source reader is broken", v.len());
    v
}

/// Everything sent with one kind of event, over all the places that send it.
#[derive(Debug, Default)]
struct Sent { keys: BTreeSet<String>, nested: BTreeMap<String, BTreeSet<String>> }

fn sent_by_kind() -> BTreeMap<String, Sent> {
    let mut m: BTreeMap<String, Sent> = BTreeMap::new();
    for e in sent() {
        let x = m.entry(e.kind).or_default();
        x.keys.extend(e.keys);
        for (k, n) in e.nested { x.nested.entry(k).or_default().extend(n); }
    }
    m
}

fn ident_at(s: &str) -> String { s.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect() }

/// `var.field` and `var.field.sub` reads in a piece of script.
fn js_reads(s: &str, var: &str) -> Vec<(String, Option<String>)> {
    let pat = format!("{var}.");
    s.match_indices(&pat).filter(|(i, _)| !s[..*i].chars().last().is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$' || c == '.'))
        .filter_map(|(i, _)| {
            let field = ident_at(&s[i + pat.len()..]);
            if field.is_empty() { return None; }
            let rest = &s[i + pat.len() + field.len()..];
            let sub = rest.strip_prefix('.').map(ident_at).filter(|x| !x.is_empty());
            Some((field, sub))
        }).collect()
}

/// The text of a call's arguments, from just after `(` to its matching `)`, skipping JS strings.
fn js_call_args(s: &str) -> &str {
    let (mut depth, mut q) = (1, None::<char>);
    let mut prev = ' ';
    for (i, c) in s.char_indices() {
        match (q, c) {
            (Some(x), c) if c == x && prev != '\\' => q = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => q = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => { depth -= 1; if depth == 0 { return &s[..i]; } }
            _ => {}
        }
        prev = c;
    }
    s
}

/// What the live page's script reads from each kind of event: fields, `field.sub` reads, and the
/// fields read from the elements of arrays (`(e.dbs||[]).forEach(d=>...d.host...)`).
#[derive(Debug, Default)]
struct PageReads { fields: BTreeSet<String>, sub: BTreeMap<String, BTreeSet<String>>, items: BTreeMap<String, BTreeSet<String>> }

fn page_script() -> &'static str {
    let i = LIVE.find("es.onmessage=").expect("the live page listens for events");
    &LIVE[i..LIVE[i..].find("</script>").unwrap() + i]
}

fn page_reads() -> BTreeMap<String, PageReads> {
    let script = page_script();
    let mut m: BTreeMap<String, PageReads> = BTreeMap::new();
    let marks: Vec<usize> = script.match_indices("e.t==='").map(|(i, _)| i).collect();
    for (n, &i) in marks.iter().enumerate() {
        let seg = &script[i..marks.get(n + 1).copied().unwrap_or(script.len())];
        let kind = seg["e.t==='".len()..].split('\'').next().unwrap().to_string();
        let r = m.entry(kind).or_default();
        for (f, sub) in js_reads(seg, "e") {
            if let Some(sub) = sub { r.sub.entry(f.clone()).or_default().insert(sub); }
            r.fields.insert(f);
        }
        for (j, _) in seg.match_indices("(e.") {
            let f = ident_at(&seg[j + 3..]);
            let rest = &seg[j + 3 + f.len()..];
            let Some(rest) = rest.strip_prefix("||[]).") else { continue };
            let Some(call) = rest.strip_prefix("forEach(").or_else(|| rest.strip_prefix("map(")) else { continue };
            let var = ident_at(call);
            if !call[var.len()..].starts_with("=>") { continue; }
            let fields: BTreeSet<String> = js_reads(js_call_args(call), &var).into_iter().map(|(x, _)| x).collect();
            // lists of plain strings (repos, images) have nothing to read from their items
            if !fields.is_empty() { r.items.entry(f).or_default().extend(fields); }
        }
    }
    m
}

fn set(names: &[&str]) -> BTreeSet<String> { names.iter().map(|s| s.to_string()).collect() }

const KINDS: [&str; 9] = ["plan", "stage", "now", "hosts", "endpoint", "repo", "image", "engine", "done"];

#[test]
fn contract_parsers_see_the_events_they_should() {
    // guards the source readers themselves, so a parsing slip cannot make the contract pass vacuously
    let sent = sent_by_kind();
    assert_eq!(sent["now"].keys, set(&["t", "text", "sub"]));
    assert_eq!(sent["done"].nested["counts"], set(&["now", "next", "later", "vendor", "safe"]));
    assert!(emitters(MAIN).len() >= 20 && emitters(DASH).len() == 1, "main.rs sends the scan events, dash.rs the final one");
    assert_eq!(sent["plan"].nested["dbs"], set(&["host", "port", "kind"]));
    let page = page_reads();
    assert!(page["done"].sub["counts"].contains("now"));
    assert_eq!(page["done"].items["top"], set(&["i", "cls", "prio", "title", "action"]));
    assert_eq!(page["plan"].items["dbs"], set(&["host", "port", "kind"]));
    assert!(page["endpoint"].fields.is_superset(&set(&["db", "host", "port", "pq", "kx", "error", "plaintext", "provider", "protocol"])));
    assert_eq!(emitters(PROGRESS).iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["_end"]);
}

#[test]
fn the_page_handles_exactly_the_event_kinds_the_scanner_sends() {
    let sent: BTreeSet<String> = sent_by_kind().into_keys().collect();
    let read: BTreeSet<String> = page_reads().into_keys().collect();
    assert_eq!(sent, set(&KINDS), "kinds sent by src/main.rs and src/dash.rs");
    assert_eq!(read, set(&KINDS), "kinds handled by the live page in src/live.rs");
}

#[test]
fn every_field_the_page_reads_is_sent_with_that_kind() {
    let sent = sent_by_kind();
    for (kind, r) in page_reads() {
        let keys = &sent[&kind].keys;
        for f in &r.fields {
            // `at` is stamped on every event by the dashboard (live::push)
            assert!(keys.contains(f) || f == "at", "the live page reads e.{f} on '{kind}' events, but no '{kind}' event sends {f:?}; sent: {keys:?}");
        }
    }
}

#[test]
fn every_nested_field_the_page_reads_is_sent() {
    let sent = sent_by_kind();
    for (kind, r) in page_reads() {
        let nested = &sent[&kind].nested;
        for (f, subs) in r.sub.iter().chain(r.items.iter()) {
            // `e.target.length`-style reads on strings have no nested keys to check
            let Some(have) = nested.get(f) else { continue };
            for s in subs { assert!(have.contains(s), "the live page reads {f}.{s} on '{kind}' events; sent: {have:?}"); }
        }
        for f in r.items.keys() { assert!(nested.contains_key(f), "the page reads items of {kind}.{f}, which is not sent as a list of objects"); }
    }
}

#[test]
fn every_stage_the_scanner_sends_is_one_the_page_draws() {
    let script = page_script();
    let stages_src = &LIVE[LIVE.find("const STAGES={{").unwrap()..];
    let stages_src = &stages_src[..stages_src.find("}};").unwrap()];
    let known: BTreeSet<String> = stages_src["const STAGES={{".len()..].split(',').map(|kv| kv.split(':').next().unwrap().trim().to_string()).collect();
    assert_eq!(known, set(&["discovery", "endpoints", "dbs", "repos", "images", "rank"]));
    let sent_ids: BTreeSet<String> = sent().into_iter().filter(|e| e.kind == "stage").filter_map(|e| e.literal.get("id").cloned()).collect();
    assert_eq!(sent_ids, known, "stage ids sent vs the page's STAGES");
    for e in sent().into_iter().filter(|e| ["stage", "repo", "image"].contains(&e.kind.as_str())) {
        let status = e.literal.get("status").unwrap_or_else(|| panic!("{} events carry a literal status", e.kind));
        assert!(status == "start" || status == "done", "{} status {status}: the page only knows start and done", e.kind);
    }
    assert!(script.contains("e.status==='start'"));
}

#[test]
fn the_end_marker_is_internal_to_the_agent() {
    assert!(!page_reads().contains_key("_end"));
    assert!(!sent().iter().any(|e| e.kind == "_end"), "only progress::Live::finish sends it");
    assert!(PROGRESS.contains("emit(json!({\"t\": \"_end\"}))"));
}

/// What the terminal reads from each kind of event, from `term::event_out`'s match arms.
fn term_reads() -> BTreeMap<String, BTreeSet<String>> {
    let start = TERM.find("fn event_out(").expect("term::event_out");
    let body = &TERM[start..start + TERM[start..].find("\n}\n").unwrap()];
    let mut m: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut kind: Option<String> = None;
    for line in body.lines() {
        let l = line.trim_start();
        if l.starts_with('"') && l.contains("=>") { kind = Some(l[1..].split('"').next().unwrap().to_string()); }
        if l.starts_with("_ =>") { kind = None; }
        let Some(k) = &kind else { continue };
        for pat in ["s(\"", "n(\"", "b(\"", "get(\""] {
            for (i, _) in l.match_indices(pat) {
                if pat != "get(\"" && l[..i].chars().last().is_some_and(|c| c.is_alphanumeric() || c == '_') { continue; }
                m.entry(k.clone()).or_default().insert(l[i + pat.len()..].split('"').next().unwrap().to_string());
            }
        }
    }
    m
}

#[test]
fn every_field_the_terminal_reads_is_sent_with_that_kind() {
    let reads = term_reads();
    assert_eq!(reads.keys().cloned().collect::<BTreeSet<_>>(), set(&["now", "hosts", "endpoint", "repo", "image", "stage"]));
    assert!(reads["endpoint"].is_superset(&set(&["db", "host", "port", "pq", "kx", "error", "plaintext", "provider"])), "{:?}", reads["endpoint"]);
    let sent = sent_by_kind();
    for (kind, fields) in reads {
        let keys = &sent.get(&kind).unwrap_or_else(|| panic!("the terminal handles '{kind}', which is never sent")).keys;
        for f in fields { assert!(keys.contains(&f), "the terminal reads {f:?} on '{kind}' events, but none sends it; sent: {keys:?}"); }
    }
}

#[test]
fn the_dashboard_stamps_each_event_with_a_time_and_closes_the_run_on_done() {
    let live: crate::live::Live = Default::default();
    let (tx, _) = tokio::sync::broadcast::channel(8);
    live.lock().unwrap().insert("r1".into(), crate::live::Run { ws: 1, view: "v".into(), target: "example.com".into(), mode: "scan".into(), started: String::new(),
                                                                 started_ms: 0, events: vec![], done: false, tx });
    crate::live::push(&live, "r1", json!({"t": "now", "text": "x"}));
    crate::live::push(&live, "r1", json!({"t": "now", "text": "y", "at": "01:02:03"}));
    crate::live::push(&live, "nope", json!({"t": "now"}));
    assert!(!live.lock().unwrap()["r1"].done);
    crate::live::push(&live, "r1", json!({"t": "done", "score": 50}));
    let l = live.lock().unwrap();
    let r = &l["r1"];
    let evs: Vec<Value> = r.events.iter().map(|s| serde_json::from_str(s).unwrap()).collect();
    assert_eq!(evs.len(), 3);
    let at = evs[0]["at"].as_str().unwrap();
    assert!(at.len() == 8 && at.chars().enumerate().all(|(i, c)| if i == 2 || i == 5 { c == ':' } else { c.is_ascii_digit() }), "{at}");
    assert_eq!(evs[1]["at"], "01:02:03", "an existing time is kept");
    assert!(r.done);
}
