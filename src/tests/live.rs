//! Tests for `live` (a child module of it, so private items are reachable via `super::`).
//! Runs are created and fed through the in-memory app; the SSE stream is read frame by frame,
//! every read under a timeout.
use super::*;
use crate::dash::suite::{assert_escaped, mixed, world, XSS};
use crate::testkit::{Resp, TestApp};
use axum::body::Body;
use axum::http::{Method, Request};
use http_body_util::BodyExt;
use proptest::prelude::*;
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

// ------------------------------------------------------------------ helpers

async fn new_run(t: &TestApp, key: &str, target: &str) -> String {
    let r = t.post_json("/api/runs", &json!({"target": target, "mode": "scan"}), Some(key)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()["run"].as_str().unwrap().to_string()
}

async fn post_events(t: &TestApp, id: &str, key: Option<&str>, evs: Value) -> Resp {
    t.post_json(&format!("/api/runs/{id}/events"), &evs, key).await
}

fn events_of(t: &TestApp, id: &str) -> Vec<Value> {
    t.state.live.lock().unwrap()[id].events.iter().map(|e| serde_json::from_str(e).unwrap()).collect()
}

fn empty_live() -> Live { Arc::new(Mutex::new(HashMap::new())) }

/// A run put straight into the map, for exact start times and many runs.
fn insert_run(live: &Live, id: &str, ws: i64, view: &str, started_ms: u128, done: bool) {
    let (tx, _) = broadcast::channel(16);
    live.lock().unwrap().insert(id.into(), Run { ws, view: view.into(), target: format!("{id}.example"), mode: "scan".into(),
        started: "1 December 2026, 09:00 UTC".into(), started_ms, events: vec![], done, tx });
}

fn is_hms(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 8 && b[2] == b':' && b[5] == b':' && s.split(':').all(|p| p.len() == 2 && p.bytes().all(|c| c.is_ascii_digit()))
}

async fn open(t: &TestApp, path: &str, cookie: Option<&str>) -> axum::response::Response {
    let mut b = Request::builder().uri(path);
    if let Some(c) = cookie { b = b.header("cookie", c); }
    tokio::time::timeout(Duration::from_secs(5), t.router.clone().oneshot(b.body(Body::empty()).unwrap())).await.expect("response in time").unwrap()
}

/// Reads Server-Sent Events from `body` until `n` data events arrived; every frame read has a 3 s timeout.
async fn read_events(body: &mut Body, n: usize) -> Vec<Value> {
    let (mut buf, mut out) = (String::new(), vec![]);
    while out.len() < n {
        let frame = tokio::time::timeout(Duration::from_secs(3), body.frame()).await.expect("an SSE frame within 3 s").expect("stream still open").expect("frame");
        if let Ok(data) = frame.into_data() { buf.push_str(std::str::from_utf8(&data).unwrap()); }
        while let Some(i) = buf.find("\n\n") {
            let chunk: String = buf.drain(..i + 2).collect();
            for line in chunk.lines() { if let Some(d) = line.strip_prefix("data: ") { out.push(serde_json::from_str(d).unwrap()); } }
        }
    }
    out
}

// ------------------------------------------------------------------ POST /api/runs

#[tokio::test]
async fn create_run_with_a_workspace_key_returns_an_id_and_live_link() {
    let w = world();
    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis();
    let r = w.t.post_json("/api/runs", &json!({"target": "example.com", "mode": "scan"}), Some(&w.key)).await;
    assert_eq!(r.status, StatusCode::OK);
    let v = r.json();
    let id = v["run"].as_str().unwrap().to_string();
    assert_eq!(id.len(), 16);
    assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(v["live"], format!("/app/w/{}/live/{id}", w.view));
    {
        let l = w.t.state.live.lock().unwrap();
        let run = &l[&id];
        assert_eq!((run.ws, run.view.as_str(), run.target.as_str(), run.mode.as_str(), run.done, run.events.len()), (w.ws, w.view.as_str(), "example.com", "scan", false, 0));
        assert!(run.started_ms >= before && run.started_ms < before + 60_000);
        assert!(run.started.ends_with(" UTC"));
    }
    assert_eq!(running(&w.t.state.live, w.ws), Some((id.clone(), "example.com".into())));
    assert_ne!(new_run(&w.t, &w.key, "example.org").await, id, "every run gets its own id");
}

#[tokio::test]
async fn create_run_without_a_valid_key_is_401() {
    let w = world();
    for key in [None, Some("r8k_wrong"), Some(w.view.as_str())] {
        let r = w.t.post_json("/api/runs", &json!({"target": "example.com", "mode": "scan"}), key).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{key:?}");
        assert_eq!(r.json()["error"], "unknown upload key");
    }
    assert!(w.t.state.live.lock().unwrap().is_empty());
}

#[tokio::test]
async fn create_run_truncates_target_and_mode_by_characters() {
    let w = world();
    let r = w.t.post_json("/api/runs", &json!({"target": "é".repeat(250), "mode": "m".repeat(30)}), Some(&w.key)).await;
    let id = r.json()["run"].as_str().unwrap().to_string();
    let l = w.t.state.live.lock().unwrap();
    assert_eq!(l[&id].target, "é".repeat(200));
    assert_eq!(l[&id].mode, "m".repeat(20));
}

#[tokio::test]
async fn create_run_needs_target_and_mode() {
    let w = world();
    assert_eq!(w.t.post_json("/api/runs", &json!({"target": "example.com"}), Some(&w.key)).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(w.t.post_json("/api/runs", &json!({"mode": "scan"}), Some(&w.key)).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(w.t.state.live.lock().unwrap().is_empty());
}

// ------------------------------------------------------------------ POST /api/runs/{id}/events

#[tokio::test]
async fn events_with_the_runs_key_are_stored_in_order_with_a_time() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    let r = post_events(&w.t, &id, Some(&w.key), json!([
        {"t": "stage", "id": "discovery", "status": "start", "label": "Finding public hostnames for example.com"},
        {"t": "now", "text": "Checking", "sub": "x", "at": "01:02:03"}])).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(r.body, "");
    post_events(&w.t, &id, Some(&w.key), json!([{"t": "hosts", "count": 3, "candidates": 40}])).await;
    let evs = events_of(&w.t, &id);
    assert_eq!(evs.iter().map(|e| e["t"].as_str().unwrap()).collect::<Vec<_>>(), ["stage", "now", "hosts"]);
    assert!(is_hms(evs[0]["at"].as_str().unwrap()), "stamped: {}", evs[0]["at"]);
    assert_eq!(evs[1]["at"], "01:02:03", "a given time is kept");
    assert_eq!(evs[2]["count"], 3);
    assert!(!w.t.state.live.lock().unwrap()[&id].done);
}

#[tokio::test]
async fn events_with_another_workspaces_key_are_refused() {
    let w = world();
    let (_, _, _, key_b, _) = w.other("b@example.org");
    let id = new_run(&w.t, &w.key, "example.com").await;
    let r = post_events(&w.t, &id, Some(&key_b), json!([{"t": "done", "score": 100}, {"t": "now", "text": "hijacked"}])).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let l = w.t.state.live.lock().unwrap();
    assert!(l[&id].events.is_empty());
    assert!(!l[&id].done);
}

#[tokio::test]
async fn events_without_a_valid_key_are_401() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    for key in [None, Some("r8k_wrong")] {
        assert_eq!(post_events(&w.t, &id, key, json!([{"t": "now"}])).await.status, StatusCode::UNAUTHORIZED, "{key:?}");
    }
    // the key is checked before the run, so an unknown run is not revealed to a wrong key
    assert_eq!(post_events(&w.t, "0000000000000000", Some("r8k_wrong"), json!([])).await.status, StatusCode::UNAUTHORIZED);
    assert!(events_of(&w.t, &id).is_empty());
}

#[tokio::test]
async fn events_for_an_unknown_run_are_404() {
    let w = world();
    assert_eq!(post_events(&w.t, "0000000000000000", Some(&w.key), json!([{"t": "now"}])).await.status, StatusCode::NOT_FOUND);
    assert_eq!(post_events(&w.t, "..%2F..%2Fetc", Some(&w.key), json!([{"t": "now"}])).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn events_body_must_be_a_json_array() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    assert_eq!(post_events(&w.t, &id, Some(&w.key), json!({"t": "now"})).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    let auth = format!("Bearer {}", w.key);
    let r = w.t.send(Method::POST, &format!("/api/runs/{id}/events"), &[("content-type", "application/json"), ("authorization", &auth)], b"[{\"t\":".to_vec()).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(events_of(&w.t, &id).is_empty());
}

#[tokio::test]
async fn events_are_capped_at_2000_per_request() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    let evs: Vec<Value> = (0..2001).map(|n| json!({"t": "now", "text": n})).collect();
    assert_eq!(post_events(&w.t, &id, Some(&w.key), Value::from(evs)).await.status, StatusCode::NO_CONTENT);
    let got = events_of(&w.t, &id);
    assert_eq!(got.len(), 2000);
    assert_eq!(got[0]["text"], 0);
    assert_eq!(got[1999]["text"], 1999);
}

#[tokio::test]
async fn events_over_5_mib_are_413() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    let auth = format!("Bearer {}", w.key);
    let r = w.t.send(Method::POST, &format!("/api/runs/{id}/events"), &[("content-type", "application/json"), ("authorization", &auth)], vec![b' '; 5 * 1024 * 1024 + 1]).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn scanner_events_cannot_carry_markup_into_the_live_page() {
    // regression: the live page writes ring, top, dashboard and several number fields into innerHTML,
    // so an upload key could post `{"t":"done","ring":"<script>…"}` and run script in members' browsers
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    let r = post_events(&w.t, &id, Some(&w.key), json!([
        {"t": "hosts", "count": "<img src=x onerror=alert(1)>", "candidates": 3},
        {"t": "repo", "target": "/src/app", "status": "done", "files": "<img src=x onerror=alert(2)>", "assets": 2, "findings": "<b>", "left_out": [1]},
        "not an event", 5, null, [1, 2],
        {"t": "done", "ring": XSS, "dashboard": "javascript:alert(3)", "top": [{"i": "<img src=x onerror=alert(4)>", "cls": "x\"><script>"}],
         "score": "<img src=x onerror=alert(5)>", "locks": 4, "findings": 4, "counts": {"now": 1, "next": 0, "later": 0, "vendor": 0, "safe": 3}}])).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    let evs = events_of(&w.t, &id);
    assert_eq!(evs.len(), 3, "non-object events are dropped");
    assert!(evs[0].get("count").is_none());
    assert_eq!(evs[0]["candidates"], 3);
    assert!(evs[1].get("files").is_none() && evs[1].get("findings").is_none() && evs[1].get("left_out").is_none());
    assert_eq!((evs[1]["assets"].as_u64(), evs[1]["target"].as_str()), (Some(2), Some("/src/app")));
    for k in ["ring", "dashboard", "top", "score"] { assert!(evs[2].get(k).is_none(), "{k} dropped"); }
    assert_eq!((evs[2]["locks"].as_u64(), evs[2]["counts"]["safe"].as_u64()), (Some(4), Some(3)));
    for e in &w.t.state.live.lock().unwrap()[&id].events { assert_escaped(e, "stored event"); }
    // a scanner's done event still finishes the run
    assert!(w.t.state.live.lock().unwrap()[&id].done);
    assert_eq!(running(&w.t.state.live, w.ws), None);
}

#[tokio::test]
async fn scanner_events_as_the_cli_sends_them_are_kept_whole() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    let sent = vec![
        json!({"t": "plan", "domain": "example.com", "repos": ["/src/app"], "images": ["registry.example.com/web:1.2"], "dbs": [{"host": "db.internal", "port": 5432, "kind": "PostgreSQL"}]}),
        json!({"t": "stage", "id": "discovery", "status": "start", "label": "Finding public hostnames for example.com", "at": "10:00:00"}),
        json!({"t": "hosts", "count": 12, "candidates": 340, "at": "10:00:01"}),
        json!({"t": "endpoint", "host": "www.example.com", "port": 443, "protocol": "TLS 1.3", "kx": "X25519MLKEM768", "pq": true, "provider": null, "error": null, "at": "10:00:02"}),
        json!({"t": "repo", "target": "/src/app", "status": "done", "files": 120, "remote": "git@example.com:team/app.git", "assets": 4, "findings": 2, "left_out": 0, "at": "10:00:03"}),
        json!({"t": "image", "target": "registry.example.com/web:1.2", "status": "done", "os": "Debian 12", "lib": "OpenSSL 3.0.15", "capable": false, "mb": 31.5, "assets": 3, "at": "10:00:04"}),
        json!({"t": "engine", "name": "cbomkit-theia", "what": "Image", "target": "registry.example.com/web:1.2", "items": 3, "status": "ok", "findings": 1, "at": "10:00:05"}),
    ];
    let mut with_at = sent.clone();
    with_at[0]["at"] = json!("09:59:59");
    post_events(&w.t, &id, Some(&w.key), Value::from(with_at.clone())).await;
    assert_eq!(events_of(&w.t, &id), with_at);
}

#[tokio::test]
async fn a_done_event_marks_the_run_finished() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    post_events(&w.t, &id, Some(&w.key), json!([{"t": "stage", "id": "rank", "status": "start"}])).await;
    assert_eq!(running(&w.t.state.live, w.ws).map(|x| x.0), Some(id.clone()));
    post_events(&w.t, &id, Some(&w.key), json!([{"t": "done", "score": 80, "locks": 2, "findings": 2, "counts": {"now": 0, "next": 1, "later": 0, "vendor": 0, "safe": 1}}])).await;
    assert!(w.t.state.live.lock().unwrap()[&id].done);
    assert_eq!(running(&w.t.state.live, w.ws), None);
    assert!(!w.get(&w.w("")).await.body.contains("is running now"));
}

// ------------------------------------------------------------------ push and running (unit)

#[test]
fn push_appends_in_order_and_stamps_a_time() {
    let live = empty_live();
    insert_run(&live, "r1", 1, "v", 0, false);
    push(&live, "r1", json!({"t": "now", "text": "a"}));
    push(&live, "r1", json!({"t": "now", "text": "b", "at": "23:59:59"}));
    let l = live.lock().unwrap();
    let evs: Vec<Value> = l["r1"].events.iter().map(|e| serde_json::from_str(e).unwrap()).collect();
    assert_eq!(evs.len(), 2);
    assert_eq!(evs[0]["text"], "a");
    assert!(is_hms(evs[0]["at"].as_str().unwrap()));
    assert_eq!(evs[1]["at"], "23:59:59");
    assert!(!l["r1"].done);
}

#[test]
fn push_keeps_non_objects_verbatim_without_a_time() {
    let live = empty_live();
    insert_run(&live, "r1", 1, "v", 0, false);
    push(&live, "r1", json!("plain"));
    push(&live, "r1", json!([1, 2]));
    assert_eq!(live.lock().unwrap()["r1"].events, vec!["\"plain\"".to_string(), "[1,2]".to_string()]);
}

#[test]
fn push_to_an_unknown_run_is_ignored() {
    let live = empty_live();
    insert_run(&live, "r1", 1, "v", 0, false);
    push(&live, "nope", json!({"t": "done"}));
    let l = live.lock().unwrap();
    assert_eq!(l.len(), 1);
    assert!(l["r1"].events.is_empty() && !l["r1"].done);
}

#[test]
fn push_marks_done_only_for_a_done_event() {
    let live = empty_live();
    insert_run(&live, "r1", 1, "v", 0, false);
    for ev in [json!({"t": "Done"}), json!({"t": 1}), json!({"status": "done"}), json!({"t": "stage", "id": "done"}), json!("done"), json!({"t": ["done"]})] {
        push(&live, "r1", ev.clone());
        assert!(!live.lock().unwrap()["r1"].done, "{ev}");
    }
    push(&live, "r1", json!({"t": "done"}));
    assert!(live.lock().unwrap()["r1"].done);
}

#[test]
fn push_broadcasts_exactly_what_it_stores() {
    let live = empty_live();
    insert_run(&live, "r1", 1, "v", 0, false);
    let mut rx = live.lock().unwrap()["r1"].tx.subscribe();
    push(&live, "r1", json!({"t": "now", "text": "a"}));
    push(&live, "r1", json!({"t": "done"}));
    let stored = live.lock().unwrap()["r1"].events.clone();
    assert_eq!(rx.try_recv().unwrap(), stored[0]);
    assert_eq!(rx.try_recv().unwrap(), stored[1]);
    assert!(rx.try_recv().is_err());
}

#[test]
fn running_ignores_finished_runs_and_other_workspaces() {
    let live = empty_live();
    assert_eq!(running(&live, 1), None);
    insert_run(&live, "done1", 1, "v1", 50, true);
    insert_run(&live, "other", 2, "v2", 60, false);
    assert_eq!(running(&live, 1), None);
    insert_run(&live, "live1", 1, "v1", 10, false);
    assert_eq!(running(&live, 1), Some(("live1".into(), "live1.example".into())));
    assert_eq!(running(&live, 2).map(|x| x.0), Some("other".into()));
    assert_eq!(running(&live, 3), None);
}

#[test]
fn running_prefers_the_newest_run() {
    // regression: with two unfinished runs (say one abandoned when a scanner was killed) the banner
    // pointed at whichever the HashMap yielded first; it now always names the newest
    for _ in 0..20 {
        let live = empty_live();
        insert_run(&live, "stale", 1, "v", 1_000, false);
        insert_run(&live, "newest", 1, "v", 3_000, false);
        insert_run(&live, "middle", 1, "v", 2_000, false);
        insert_run(&live, "finished", 1, "v", 9_000, true);
        assert_eq!(running(&live, 1).map(|x| x.0), Some("newest".into()));
    }
}

#[tokio::test]
async fn creating_a_run_drops_the_oldest_finished_runs_beyond_50() {
    // regression: pruning took finished runs in HashMap order, so a run that just finished could be
    // dropped while week-old ones stayed
    let w = world();
    for i in 1..=60u128 { insert_run(&w.t.state.live, &format!("d{i:02}"), w.ws, &w.view, i * 1000, true); }
    for i in 0..3u128 { insert_run(&w.t.state.live, &format!("open{i}"), w.ws, &w.view, i, false); }
    let id = new_run(&w.t, &w.key, "example.com").await;
    let l = w.t.state.live.lock().unwrap();
    assert_eq!(l.len(), 51, "63 runs, 13 oldest finished dropped, one added");
    for i in 1..=13 { assert!(!l.contains_key(&format!("d{i:02}")), "d{i:02} is among the oldest"); }
    for i in 14..=60 { assert!(l.contains_key(&format!("d{i:02}")), "d{i:02} is among the newest"); }
    for i in 0..3 { assert!(l.contains_key(&format!("open{i}")), "runs in progress are never dropped"); }
    assert!(l.contains_key(&id));
}

#[tokio::test]
async fn creating_a_run_never_drops_runs_in_progress() {
    let w = world();
    for i in 0..55u128 { insert_run(&w.t.state.live, &format!("open{i}"), w.ws, &w.view, i, false); }
    for i in 0..3u128 { insert_run(&w.t.state.live, &format!("done{i}"), w.ws, &w.view, 100 + i, true); }
    new_run(&w.t, &w.key, "example.com").await;
    let l = w.t.state.live.lock().unwrap();
    assert_eq!(l.len(), 56, "all 3 finished go, all 55 in progress stay, one added");
    assert!(l.values().all(|r| !r.done));
}

#[tokio::test]
async fn up_to_50_runs_nothing_is_dropped() {
    let w = world();
    for i in 0..50u128 { insert_run(&w.t.state.live, &format!("d{i}"), w.ws, &w.view, i, true); }
    new_run(&w.t, &w.key, "example.com").await;
    assert_eq!(w.t.state.live.lock().unwrap().len(), 51);
}

// ------------------------------------------------------------------ SSE stream

#[tokio::test]
async fn stream_replays_stored_events_to_a_member() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    post_events(&w.t, &id, Some(&w.key), json!([{"t": "stage", "id": "discovery", "status": "start", "at": "10:00:00"},
        {"t": "hosts", "count": 2, "candidates": 9, "at": "10:00:01"}, {"t": "stage", "id": "discovery", "status": "done", "at": "10:00:02"}])).await;
    let res = open(&w.t, &w.w(&format!("/live/{id}/events")), Some(&w.cookie)).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/event-stream");
    let mut body = res.into_body();
    let got = read_events(&mut body, 3).await;
    assert_eq!(got, events_of(&w.t, &id));
    assert_eq!(got.iter().map(|e| e["at"].as_str().unwrap()).collect::<Vec<_>>(), ["10:00:00", "10:00:01", "10:00:02"]);
}

#[tokio::test]
async fn stream_delivers_events_that_arrive_after_it_opened() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    post_events(&w.t, &id, Some(&w.key), json!([{"t": "now", "text": "first"}])).await;
    let mut body = open(&w.t, &w.w(&format!("/live/{id}/events")), Some(&w.cookie)).await.into_body();
    assert_eq!(read_events(&mut body, 1).await[0]["text"], "first");
    post_events(&w.t, &id, Some(&w.key), json!([{"t": "now", "text": "second"}, {"t": "now", "text": "third"}])).await;
    let got = read_events(&mut body, 2).await;
    assert_eq!((got[0]["text"].as_str(), got[1]["text"].as_str()), (Some("second"), Some("third")));
    // the upload's done event reaches the open stream too
    let auth = format!("Bearer {}", w.key);
    w.t.send(Method::POST, "/api/upload", &[("content-type", "application/json"), ("authorization", &auth), ("x-rot8-run", &id)],
        serde_json::to_vec(&mixed("example.com")).unwrap()).await;
    let done = read_events(&mut body, 1).await;
    assert_eq!(done[0]["t"], "done");
    assert_eq!(done[0]["score"], 49);
}

#[tokio::test]
async fn stream_refuses_non_members_and_signed_out_visitors() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    post_events(&w.t, &id, Some(&w.key), json!([{"t": "now", "text": "private"}])).await;
    let path = w.w(&format!("/live/{id}/events"));
    let (_, stranger) = w.t.user("stranger@example.org");
    let r = w.t.get(&path, Some(&stranger)).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(!r.body.contains("private"));
    let r = w.t.get(&path, None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), format!("/signin?next={path}"));
}

#[tokio::test]
async fn stream_and_page_refuse_a_run_of_another_workspace() {
    // the user belongs to both workspaces; a run of B is not reachable through A's link
    let w = world();
    let (ws_b, key_b, view_b) = w.t.workspace(w.uid, "Second team");
    let run_b = new_run(&w.t, &key_b, "b.example.org").await;
    assert_eq!(w.t.state.live.lock().unwrap()[&run_b].ws, ws_b);
    for p in [format!("/live/{run_b}/events"), format!("/live/{run_b}")] {
        let r = w.get(&w.w(&p)).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{p}");
    }
    assert_eq!(open(&w.t, &format!("/app/w/{view_b}/live/{run_b}/events"), Some(&w.cookie)).await.status(), StatusCode::OK);
    assert_eq!(w.get(&format!("/app/w/{view_b}/live/{run_b}")).await.status, StatusCode::OK);
}

#[tokio::test]
async fn stream_of_an_unknown_run_is_404() {
    let w = world();
    assert_eq!(w.get(&w.w("/live/0000000000000000/events")).await.status, StatusCode::NOT_FOUND);
}

// ------------------------------------------------------------------ live page

#[tokio::test]
async fn live_page_renders_for_a_member_with_the_target_escaped() {
    let w = world();
    let id = new_run(&w.t, &w.key, &format!("{XSS}.example.com")).await;
    let (started, started_ms) = { let l = w.t.state.live.lock().unwrap(); (l[&id].started.clone(), l[&id].started_ms) };
    let r = w.get(&w.w(&format!("/live/{id}"))).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_escaped(&r.body, "live page");
    assert!(r.body.contains("<h1>&lt;script&gt;alert(&quot;rot8&quot;)&lt;/script&gt;.example.com</h1>"));
    assert!(r.body.contains(&format!("Started {started}")));
    assert!(r.body.contains(&format!("const T0={started_ms};")));
    assert!(r.body.contains(&format!("<a class=\"btn\" id=\"d-open\" href=\"/app/w/{}\"", w.view)));
    assert!(r.body.contains("new EventSource(location.pathname+'/events')"));
    assert!(r.body.contains(&format!("<a class=\"on\" href=\"/app/w/{}/scans\">", w.view)), "Scans is the active section");
    assert!(r.body.contains("<title>Example team · Rot8</title>"));
}

#[tokio::test]
async fn live_page_refuses_strangers_and_unknown_runs() {
    let w = world();
    let id = new_run(&w.t, &w.key, "example.com").await;
    let (_, stranger) = w.t.user("stranger@example.org");
    let r = w.t.get(&w.w(&format!("/live/{id}")), Some(&stranger)).await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::NOT_FOUND, "No such workspace"));
    let r = w.get(&w.w("/live/ffffffffffffffff")).await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::NOT_FOUND, "No such scan"));
    let r = w.t.get(&w.w(&format!("/live/{id}")), None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

// ------------------------------------------------------------------ sanitize (unit)

#[test]
fn sanitize_drops_everything_but_objects() {
    for v in [json!(null), json!(true), json!(3), json!("done"), json!([{"t": "done"}])] {
        assert_eq!(sanitize(v.clone()), None, "{v}");
    }
    assert_eq!(sanitize(json!({})), Some(json!({})));
}

#[test]
fn sanitize_strips_server_only_fields_and_non_numeric_numbers() {
    let out = sanitize(json!({"t": "done", "ring": "<svg>", "top": [], "dashboard": "/x", "score": "90", "locks": 3, "findings": null, "count": true,
                              "mb": 1.5, "files": {"n": 1}, "assets": [2], "left_out": 0, "candidates": -1, "text": "<b>kept, written as text</b>"})).unwrap();
    assert_eq!(out, json!({"t": "done", "locks": 3, "mb": 1.5, "left_out": 0, "candidates": -1, "text": "<b>kept, written as text</b>"}));
}

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![Just(Value::Null), any::<bool>().prop_map(Value::from), any::<i64>().prop_map(Value::from),
                           (-1e9f64..1e9).prop_map(Value::from), any::<String>().prop_map(Value::from)];
    leaf.prop_recursive(3, 24, 4, |inner| prop_oneof![
        proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::from),
        proptest::collection::btree_map(any::<String>(), inner, 0..4).prop_map(|m| Value::Object(m.into_iter().collect())),
    ])
}

fn event_key() -> impl Strategy<Value = String> {
    let known: Vec<String> = NUMERIC.iter().chain(SERVER_ONLY.iter()).chain(["t", "at", "host", "target"].iter()).map(|s| s.to_string()).collect();
    prop_oneof![proptest::sample::select(known), any::<String>()]
}

proptest! {
    #[test]
    fn sanitize_keeps_only_safe_fields(obj in proptest::collection::btree_map(event_key(), json_value(), 0..10)) {
        let input: serde_json::Map<String, Value> = obj.into_iter().collect();
        let out = sanitize(Value::Object(input.clone())).unwrap();
        let out = out.as_object().unwrap();
        for k in SERVER_ONLY { prop_assert!(!out.contains_key(k)); }
        for k in NUMERIC { prop_assert!(out.get(k).is_none_or(|v| v.is_number())); }
        for (k, v) in &input {
            let keep = !SERVER_ONLY.contains(&k.as_str()) && (!NUMERIC.contains(&k.as_str()) || v.is_number());
            prop_assert_eq!(out.get(k), if keep { Some(v) } else { None });
        }
    }

    #[test]
    fn sanitize_never_accepts_a_non_object(v in json_value().prop_filter("not an object", |v| !v.is_object())) {
        prop_assert_eq!(sanitize(v), None);
    }
}
