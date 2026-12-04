//! `rot8 serve` as a child process, with a user, workspace and keys written straight into its SQLite file,
//! and the real binary uploading scans to it over 127.0.0.1.
use crate::common::{demo_repo, http, now, open_db, read_json, scans, seed, serve, Sandbox, Seeded, Served};
use serde_json::{json, Value};

async fn setup() -> (Sandbox, Served, Seeded) {
    let sb = Sandbox::new();
    let srv = serve(&sb).await;
    let seeded = seed(&srv.db, "owner@example.com", "Payments team");
    (sb, srv, seeded)
}

/// `rot8 scan --repos <demo repository> --out <out>` plus `extra`.
fn scan_args(out: &str, extra: &[&str]) -> Vec<String> {
    let mut a = vec!["scan".to_string(), "--repos".into(), demo_repo().display().to_string(), "--out".into(), out.into()];
    a.extend(extra.iter().map(|s| s.to_string()));
    a
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scan_uploaded_with_an_agent_key_is_stored_and_shown_on_the_dashboard() {
    let (sb, srv, s) = setup().await;
    let out = sb.path("out").display().to_string();
    let r = sb.run(&scan_args(&out, &["--upload", &srv.base, "--key", &s.agent_key, "--yes"])).await;
    r.ok();
    assert!(r.stdout.contains(&format!("Watch live: {}/app/w/{}/live/", srv.base, s.view)), "{}", r.stdout);
    assert!(r.stdout.contains(&format!("Uploaded. Dashboard: {}/app/w/{}", srv.base, s.view)), "{}", r.stdout);

    let local = read_json(&sb.path("out").join("rot8-report.json"));
    let stored = scans(&srv.db, s.ws);
    assert_eq!(stored.len(), 1);
    let (target, mode, locks, json) = &stored[0];
    assert_eq!((target.as_str(), mode.as_str()), (demo_repo().display().to_string().as_str(), "scan"));
    assert_eq!(*locks as usize, local["locks"].as_array().unwrap().len());
    assert_eq!(json["score"], local["score"]);
    let code = |v: &Value| v["locks"].as_array().unwrap().iter().filter(|l| l["id"].as_str().unwrap().starts_with("code:")).map(|l| l["extra"].clone()).collect::<Vec<_>>();
    assert!(code(&local).iter().all(Value::is_string), "the local report keeps code snippets");
    assert!(!code(json).is_empty() && code(json).iter().all(Value::is_null), "uploads never carry code");
    let used: Option<i64> = open_db(&srv.db).query_row("SELECT last_used FROM keys WHERE ws = ?1", [s.ws], |r| r.get(0)).unwrap();
    assert!(used.is_some_and(|t| t >= now() - 60), "the agent key is marked as used");

    let c = http();
    let page = c.get(format!("{}/app/w/{}/scans", srv.base, s.view)).header("cookie", &s.cookie).send().await.unwrap();
    assert_eq!(page.status(), 200);
    let body = page.text().await.unwrap();
    assert!(body.contains("1 uploaded") && body.contains(&demo_repo().display().to_string()), "the scan list shows it");
    let sid: i64 = open_db(&srv.db).query_row("SELECT id FROM scans WHERE ws = ?1", [s.ws], |r| r.get(0)).unwrap();
    let cbom = c.get(format!("{}/app/w/{}/scan/{sid}/cbom", srv.base, s.view)).header("cookie", &s.cookie).send().await.unwrap();
    assert_eq!(cbom.status(), 200);
    assert_eq!(cbom.headers()["content-disposition"], "attachment; filename=\"rot8-cbom.json\"");
    let cbom: Value = cbom.json().await.unwrap();
    assert_eq!(cbom["components"].as_array().unwrap().len(), *locks as usize);
    let status: Value = c.get(format!("{}/app/w/{}/status", srv.base, s.view)).header("cookie", &s.cookie).send().await.unwrap().json().await.unwrap();
    assert_eq!(status, json!({"scans": 1, "live": null}), "the live run finished with the upload");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_with_an_unknown_key_fails_and_stores_nothing() {
    let (sb, srv, s) = setup().await;
    let out = sb.path("out").display().to_string();
    let r = sb.run(&scan_args(&out, &["--upload", &srv.base, "--key", "r8k_00000000000000000000000000000000", "--yes"])).await;
    assert_eq!(r.code, Some(1), "a refused upload fails the run\n{}", r.stdout);
    assert!(r.stderr.contains(&format!("upload to {} failed: unknown upload key", srv.base)), "{}", r.stderr);
    assert!(!r.stdout.contains("Watch live"), "no live view without a valid key");
    assert!(scans(&srv.db, s.ws).is_empty());
    assert!(sb.path("out").join("rot8-report.json").is_file(), "the local report is still written");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_asks_first_and_no_answer_sends_nothing() {
    let (sb, srv, s) = setup().await;
    let out = sb.path("out").display().to_string();
    let r = sb.run(&scan_args(&out, &["--upload", &srv.base, "--key", &s.agent_key])).await;
    r.ok();
    assert!(r.stdout.contains(&format!("Upload to {}: 9 locks and 0 endpoints.", srv.base)), "{}", r.stdout);
    assert!(r.stdout.contains("Send it? [y/N]") && r.stdout.contains("Not sent."), "{}", r.stdout);
    assert!(!r.stdout.contains("Watch live"), "nothing streams before the answer");
    assert!(scans(&srv.db, s.ws).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answering_yes_at_the_prompt_uploads() {
    let (sb, srv, s) = setup().await;
    let out = sb.path("out").display().to_string();
    let r = sb.run_cmd(sb.cmd(&scan_args(&out, &["--upload", &srv.base, "--key", &s.legacy_key])), Some("yes\n")).await;
    r.ok();
    assert!(r.stdout.contains("Uploaded. Dashboard:"), "{}", r.stdout);
    assert_eq!(scans(&srv.db, s.ws).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_then_every_scan_uploads_until_disconnect() {
    let (sb, srv, s) = setup().await;
    let r = sb.run(&["connect", "--url", &format!("{}/", srv.base), "--key", &s.legacy_key]).await;
    r.ok();
    assert!(r.stdout.contains(&format!("Connected to Payments team at {}.", srv.base)), "{}", r.stdout);
    assert_eq!(read_json(&sb.config_file()), json!({"url": srv.base, "key": s.legacy_key, "workspace": "Payments team"}));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(sb.config_file()).unwrap().permissions().mode() & 0o777, 0o600, "the key file is private");
    }

    let o1 = sb.path("o1").display().to_string();
    let r = sb.run(&scan_args(&o1, &[])).await;
    r.ok();
    assert!(r.stdout.contains("Uploading to Payments team (connected workspace; --no-upload to skip)"), "{}", r.stdout);
    assert!(r.stdout.contains(&format!("Watch live: {}/app/w/{}/live/", srv.base, s.view)));
    assert_eq!(scans(&srv.db, s.ws).len(), 1);

    let o2 = sb.path("o2").display().to_string();
    let r = sb.run(&scan_args(&o2, &["--no-upload"])).await;
    r.ok();
    assert!(!r.stdout.contains("Uploading") && !r.stdout.contains("Watch live"));
    assert_eq!(scans(&srv.db, s.ws).len(), 1, "--no-upload skips one run");

    let r = sb.run(&["disconnect"]).await;
    r.ok();
    assert!(r.stdout.contains("Disconnected. Scans will no longer upload."));
    assert!(!sb.config_file().exists());
    let o3 = sb.path("o3").display().to_string();
    let r = sb.run(&scan_args(&o3, &[])).await;
    r.ok();
    assert!(r.stdout.contains("Not uploaded: this machine is not connected"), "{}", r.stdout);
    assert_eq!(scans(&srv.db, s.ws).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_with_an_unknown_key_fails_and_saves_nothing() {
    let (sb, srv, _) = setup().await;
    let r = sb.run(&["connect", "--url", &srv.base, "--key", "r8k_00000000000000000000000000000000"]).await;
    assert_eq!(r.code, Some(1));
    assert!(r.stderr.contains(&format!("the dashboard at {} did not accept this key", srv.base)), "{}", r.stderr);
    assert!(!sb.config_file().exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rot8_url_and_rot8_key_in_the_environment_upload_like_a_connected_machine() {
    let (sb, srv, s) = setup().await;
    let out = sb.path("out").display().to_string();
    let mut c = sb.cmd(&scan_args(&out, &[]));
    c.env("ROT8_URL", format!("{}/", srv.base)).env("ROT8_KEY", &s.agent_key);
    let r = sb.run_cmd(c, None).await;
    r.ok();
    assert!(r.stdout.contains(&format!("Uploading to {} (connected workspace", srv.base)), "{}", r.stdout);
    assert_eq!(scans(&srv.db, s.ws).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dashboard_pages_need_a_session_and_the_key_api_needs_a_key() {
    let (_sb, srv, s) = setup().await;
    let c = http();
    let r = c.get(format!("{}/app/w/{}", srv.base, s.view)).send().await.unwrap();
    assert_eq!(r.status(), 303);
    assert_eq!(r.headers()["location"], format!("/signin?next=/app/w/{}", s.view).as_str());
    let r = c.get(format!("{}/app/w/{}", srv.base, s.view)).header("cookie", &s.cookie).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().contains("Payments team"));
    let r = c.get(format!("{}/api/workspace", srv.base)).bearer_auth(&s.agent_key).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap(), json!({"name": "Payments team", "dashboard": format!("/app/w/{}", s.view)}));
    let r = c.get(format!("{}/api/workspace", srv.base)).bearer_auth("r8k_00000000000000000000000000000000").send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = c.get(format!("{}/", srv.base)).send().await.unwrap();
    assert_eq!(r.status(), 200, "the website itself is public");
}

/// `rot8 login` end to end: the CLI starts a device login, a signed-in member approves the code in
/// the browser (here: the same POST the /device page makes), the CLI saves the connection readable
/// by this user only, and from then on a scan uploads without being asked.
#[tokio::test]
async fn login_approved_in_the_browser_connects_this_machine() {
    use tokio::io::AsyncBufReadExt;
    let sb = Sandbox::new();
    let s = serve(&sb).await;
    let seeded = seed(&s.db, "login@example.com", "Login test");

    let mut child = sb.cmd(&["login", "--url", &s.base]).spawn().expect("rot8 login starts");
    let mut out = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let code = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        while let Some(line) = out.next_line().await.unwrap() {
            if let Some((_, rest)) = line.split_once("Confirm this code in your browser:") {
                return rest.replace("\x1b[1m", "").replace("\x1b[0m", "").trim().to_string();
            }
        }
        panic!("rot8 login never showed a code")
    }).await.expect("a code within 15 s");
    assert!(!code.is_empty());

    let form = format!("code={}&ws={}&decision=approve", code, seeded.view);
    let r = reqwest::Client::new().post(format!("{}/device", s.base))
        .header("cookie", &seeded.cookie).header("origin", &s.base)
        .header("content-type", "application/x-www-form-urlencoded").body(form)
        .send().await.unwrap();
    assert!(r.status().is_success() || r.status().is_redirection(), "approval answered {}", r.status());

    let status = tokio::time::timeout(std::time::Duration::from_secs(20), child.wait()).await.expect("login finishes after approval").unwrap();
    let mut rest = String::new();
    while let Ok(Some(l)) = out.next_line().await { rest.push_str(&l); rest.push('\n'); }
    assert!(status.success(), "rot8 login failed:\n{rest}");
    assert!(rest.contains("Connected to Login test"), "{rest}");

    // the saved connection: this dashboard, a fresh agent key, readable by this user only
    let cfg: Value = serde_json::from_str(&std::fs::read_to_string(sb.config_file()).unwrap()).unwrap();
    let saved = cfg.to_string();
    assert!(saved.contains(&s.base), "{saved}");
    let key = cfg.as_object().unwrap().values().filter_map(|v| v.as_str()).find(|v| v.starts_with("r8k_")).expect("an agent key").to_string();
    assert_ne!(key, seeded.legacy_key);
    assert_ne!(key, seeded.agent_key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(sb.config_file()).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let raw_in_db: i64 = open_db(&s.db).query_row("SELECT count(*) FROM keys WHERE key_hash = ?1", [key.as_str()], |r| r.get(0)).unwrap();
    assert_eq!(raw_in_db, 0, "the dashboard keeps only the key's hash");

    // a connected machine uploads every scan, without --upload
    assert!(scans(&s.db, seeded.ws).is_empty());
    sb.run(&["scan", "--repos", demo_repo().to_str().unwrap(), "--out", "out"]).await.ok();
    assert_eq!(scans(&s.db, seeded.ws).len(), 1, "the scan reached the workspace the login chose");
}
