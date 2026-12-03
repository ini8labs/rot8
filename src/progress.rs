//! Client side of live scans: events (stages, endpoints, engine runs) are batched every ~300 ms and
//! posted to the dashboard while the scan runs. Only used when this machine is connected (or
//! --upload --yes was given): the same inventory rules apply, never keys and never code.
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

static TX: OnceLock<UnboundedSender<Value>> = OnceLock::new();

pub fn emit(v: Value) {
    crate::term::on_event(&v);
    if let Some(t) = TX.get() { let _ = t.send(v); }
}

pub struct Live {
    pub run: String,
    pub link: String,
    task: tokio::task::JoinHandle<()>,
}

/// Opens a live run on the dashboard. Returns None (and the scan carries on) if the dashboard is unreachable.
pub async fn start(base: &str, key: &str, target: &str, mode: &str) -> Option<Live> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().ok()?;
    let v: Value = client.post(format!("{base}/api/runs")).bearer_auth(key).json(&json!({"target": target, "mode": mode})).send().await.ok()?.json().await.ok()?;
    let run = v.get("run")?.as_str()?.to_string();
    let link = format!("{base}{}", v.get("live")?.as_str()?);
    let (tx, mut rx) = unbounded_channel::<Value>();
    TX.set(tx).ok()?;
    let (url, key) = (format!("{base}/api/runs/{run}/events"), key.to_string());
    let task = tokio::spawn(async move {
        loop {
            let Some(first) = rx.recv().await else { break };
            let mut batch = vec![first];
            tokio::time::sleep(Duration::from_millis(300)).await;
            while let Ok(e) = rx.try_recv() { batch.push(e); }
            let end = batch.iter().any(|e| e.get("t").and_then(|t| t.as_str()) == Some("_end"));
            batch.retain(|e| e.get("t").and_then(|t| t.as_str()) != Some("_end"));
            if !batch.is_empty() { let _ = client.post(&url).bearer_auth(&key).json(&batch).send().await; }
            if end { break; }
        }
    });
    Some(Live { run, link, task })
}

impl Live {
    /// Flushes the remaining events.
    pub async fn finish(self) {
        emit(json!({"t": "_end"}));
        let _ = tokio::time::timeout(Duration::from_secs(10), self.task).await;
    }
}

#[cfg(test)]
#[path = "tests/progress.rs"]
mod suite;
