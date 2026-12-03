//! Client side of live scans: events (stages, endpoints, engine runs) are batched every ~300 ms and
//! posted to the dashboard while the scan runs. Only used when this machine is connected (or
//! --upload --yes was given): the same inventory rules apply, never keys and never code.
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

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
    let (run, link) = open_run(&client, base, key, target, mode).await?;
    let (tx, rx) = unbounded_channel::<Value>();
    TX.set(tx).ok()?;
    let (url, key) = (format!("{base}/api/runs/{run}/events"), key.to_string());
    let task = tokio::spawn(pump(rx, Duration::from_millis(300), move |batch| {
        let req = client.post(&url).bearer_auth(&key).json(&batch);
        async move { let _ = req.send().await; }
    }));
    Some(Live { run, link, task })
}

/// Asks the dashboard for a new run: (run id, link to its live page). None if the dashboard is
/// unreachable, refuses the key or answers something else.
async fn open_run(client: &reqwest::Client, base: &str, key: &str, target: &str, mode: &str) -> Option<(String, String)> {
    let v: Value = client.post(format!("{base}/api/runs")).bearer_auth(key).json(&json!({"target": target, "mode": mode})).send().await.ok()?.json().await.ok()?;
    let run = v.get("run")?.as_str()?.to_string();
    let link = format!("{base}{}", v.get("live")?.as_str()?);
    Some((run, link))
}

/// Takes the end marker out of a batch; true if it was there.
fn take_end(batch: &mut Vec<Value>) -> bool {
    let is_end = |e: &Value| e.get("t").and_then(|t| t.as_str()) == Some("_end");
    let end = batch.iter().any(is_end);
    batch.retain(|e| !is_end(e));
    end
}

/// Sends events in batches: after the first event of a batch it waits `window`, then sends that
/// event and everything queued behind it, in order, in one call. Stops after the end marker (which
/// is never sent) or when every sender is gone.
async fn pump<F, Fut>(mut rx: UnboundedReceiver<Value>, window: Duration, mut post: F)
where
    F: FnMut(Vec<Value>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    loop {
        let Some(first) = rx.recv().await else { break };
        let mut batch = vec![first];
        tokio::time::sleep(window).await;
        while let Ok(e) = rx.try_recv() { batch.push(e); }
        let end = take_end(&mut batch);
        if !batch.is_empty() { post(batch).await; }
        if end { break; }
    }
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
