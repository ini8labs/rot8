//! rot8: find every RSA and elliptic-curve lock, rank it, and say how to rotate it.
mod auth;
mod dash;
mod discover;
mod live;
mod onboard;
mod progress;
mod engines;
mod files;
mod imageinfo;
mod kube;
mod model;
mod report;
mod rules;
mod server;
mod ssh;
mod term;
mod tls;
mod ui;
#[cfg(test)]
mod testkit;

use clap::{Parser, Subcommand};
use model::*;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser)]
#[command(name = "rot8", version, about = "Post-quantum readiness: find every RSA and elliptic-curve lock, then rotate it. By INI8 Labs.")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Outside view: TLS (and optional SSH) handshakes against a domain's public endpoints
    Check {
        domain: String,
        /// Extra hostnames to check
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// Also check these hosts' SSH servers on port 22
        #[arg(long)]
        ssh: Vec<String>,
        /// Skip public sources (certificate logs, passive DNS); DNS names and website links are still used
        #[arg(long)]
        no_ct: bool,
        /// Most hostnames to check
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// How many years the protected data must stay secret (unanswered = assume 10)
        #[arg(long)]
        data_years: Option<f32>,
        /// Upload the inventory to a Rot8 dashboard (asks first; sends no keys and no code)
        #[arg(long)]
        upload: Option<String>,
        /// Workspace upload key for --upload
        #[arg(long)]
        key: Option<String>,
        /// Upload without asking
        #[arg(long)]
        yes: bool,
        /// Do not upload this run, even if this machine is connected to a workspace
        #[arg(long)]
        no_upload: bool,
        #[arg(long, default_value = "rot8-out")]
        out: PathBuf,
    },
    /// Outside view plus repositories: keys, certificates, TLS/SSH configs and RSA/ECC code
    Scan {
        #[arg(long)]
        domain: Option<String>,
        #[arg(long = "repos")]
        repos: Vec<PathBuf>,
        /// Container images to scan (read straight from the registry), e.g. nginx:1.27
        #[arg(long = "images")]
        images: Vec<String>,
        /// Databases to check, e.g. postgres://db.internal:5432, mysql://…:3306, rediss://…:6380, mongodb://…:27017
        #[arg(long = "db")]
        dbs: Vec<String>,
        /// Run inside a Kubernetes cluster: find running images, TLS services and databases on its own
        #[arg(long)]
        kubernetes: bool,
        /// Also scan every image the repositories reference (by default only database images are added)
        #[arg(long)]
        all_repo_images: bool,
        #[arg(long = "host")]
        hosts: Vec<String>,
        #[arg(long)]
        ssh: Vec<String>,
        #[arg(long)]
        no_ct: bool,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        data_years: Option<f32>,
        /// Upload the inventory to a Rot8 dashboard (asks first; sends no keys and no code)
        #[arg(long)]
        upload: Option<String>,
        /// Workspace upload key for --upload
        #[arg(long)]
        key: Option<String>,
        /// Upload without asking
        #[arg(long)]
        yes: bool,
        /// Do not upload this run, even if this machine is connected to a workspace
        #[arg(long)]
        no_upload: bool,
        #[arg(long, default_value = "rot8-out")]
        out: PathBuf,
    },
    /// Connect this machine to a dashboard workspace: from then on every scan uploads its inventory
    Connect {
        /// Dashboard address, e.g. https://rot8.io or http://localhost:8088
        #[arg(long)]
        url: String,
        /// Workspace upload key (r8k_...)
        #[arg(long)]
        key: String,
    },
    /// Stop uploading: forget the connected workspace
    Disconnect,
    /// Connect this machine to your Rot8 dashboard: confirm a code in the browser, no key to copy
    Login {
        /// Dashboard address (default: $ROT8_URL, else https://rot8.io)
        #[arg(long)]
        url: Option<String>,
    },
    /// Run the Rot8 website locally (domain check in the browser)
    Serve {
        #[arg(long, default_value_t = 8088)]
        port: u16,
        /// Address to listen on (127.0.0.1 keeps it on this machine)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// SQLite file for dashboard workspaces and uploaded scans
        #[arg(long, default_value = "rot8-data.db")]
        data: String,
    },
}

pub fn now_string() -> String {
    let t = time::OffsetDateTime::now_utc();
    format!("{} {} {}, {:02}:{:02} UTC", t.day(), t.month(), t.year(), t.hour(), t.minute())
}

async fn probe_all(hosts: &[discover::HostInfo]) -> Vec<Endpoint> {
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    let mut tasks = vec![];
    for h in hosts.iter().cloned() {
        let sem = sem.clone();
        tasks.push(tokio::spawn(async move {
            let _p = sem.acquire().await;
            let mut e = tls::probe(&h.name, 443).await;
            e.ip = h.ips.first().map(|i| i.to_string()).unwrap_or_default();
            e.provider = h.provider.as_ref().map(|p| p.0.clone());
            e.managed = h.provider.as_ref().map(|p| p.1).unwrap_or(false);
            e.found_by = h.found_by.clone();
            progress::emit(serde_json::json!({"t": "endpoint", "host": e.host, "port": e.port, "protocol": e.protocol, "kx": e.kx, "pq": e.pq,
                "provider": e.provider, "error": e.error}));
            e
        }));
    }
    let mut out = vec![];
    for t in tasks { if let Ok(e) = t.await { out.push(e); } }
    out
}

/// The outside check: discover hostnames, probe them in parallel, then probe any new names found
/// inside the certificates. Mail (MX) handled by a known provider becomes a vendor finding.
pub async fn outside(domain: &str, extra: &[String], ssh_hosts: &[String], use_osint: bool, limit: usize) -> (Vec<Endpoint>, Vec<Finding>, EngineRun, Vec<String>) {
    let t = Instant::now();
    progress::emit(serde_json::json!({"t": "stage", "id": "discovery", "status": "start", "label": format!("Finding public hostnames for {domain}")}));
    progress::emit(serde_json::json!({"t": "now", "text": format!("Finding public hostnames for {domain}"), "sub": "Certificate logs, passive DNS, 300 common names, the site's own links"}));
    let disc = discover::discover(domain, extra, use_osint).await;
    let mut hosts = disc.hosts.clone();
    let skipped = hosts.len().saturating_sub(limit);
    hosts.truncate(limit);
    progress::emit(serde_json::json!({"t": "hosts", "count": hosts.len(), "candidates": disc.candidates}));
    progress::emit(serde_json::json!({"t": "stage", "id": "discovery", "status": "done"}));
    progress::emit(serde_json::json!({"t": "stage", "id": "endpoints", "status": "start", "label": format!("Handshakes with {} hosts", hosts.len())}));
    progress::emit(serde_json::json!({"t": "now", "text": format!("Checking {} public endpoints of {domain}", hosts.len()), "sub": "Two TLS handshakes each: hybrid post-quantum only, then classical"}));
    let mut eps = probe_all(&hosts).await;
    // second round: names listed inside the certificates we just saw
    let seen: std::collections::BTreeSet<String> = disc.hosts.iter().map(|h| h.name.clone()).collect();
    let sans: Vec<String> = eps.iter().filter_map(|e| e.cert.as_ref()).flat_map(|c| c.sans.clone())
        .filter(|n| !n.starts_with('*') && !seen.contains(n)).collect::<std::collections::BTreeSet<_>>().into_iter().take(limit.saturating_sub(hosts.len())).collect();
    let more = discover::resolve_more(domain, &sans).await;
    let n_more = more.len();
    eps.extend(probe_all(&more).await);
    for h in ssh_hosts {
        let e = ssh::probe(h, 22).await;
        progress::emit(serde_json::json!({"t": "endpoint", "host": e.host, "port": 22, "protocol": "SSH", "kx": e.kx, "pq": e.pq, "provider": null, "error": e.error}));
        eps.push(e);
    }
    progress::emit(serde_json::json!({"t": "stage", "id": "endpoints", "status": "done"}));

    let mut findings = vec![];
    for m in &disc.mx {
        if let Some((p, true)) = &m.provider {
            findings.push(Finding { key: format!("mx:{p}"), title: format!("Email · {p}"), what: format!("Mail exchanger {}", m.name), algorithm: "SMTP TLS".into(),
                place: Place { kind: "Outside".into(), path: m.name.clone(), how: "DNS MX record".into() }, internet_facing: true,
                class: Class::VendorService { provider: p.clone() }, extra: None });
        }
    }
    let mut notes = vec![];
    let src = disc.per_source.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ");
    notes.push(format!("Hostnames: {} candidate names, {} resolved ({src}){}{}{}.", disc.candidates, disc.hosts.len(),
        if n_more > 0 { format!(", plus {n_more} from certificate names") } else { String::new() },
        if disc.wildcard { "; wildcard DNS detected, guessed names on the wildcard address were dropped" } else { "" },
        if skipped > 0 { format!("; {skipped} more hostnames not checked (limit {limit})") } else { String::new() }));
    if disc.mx.iter().any(|m| m.provider.is_none()) {
        notes.push(format!("Self-hosted mail servers ({}) are listed but not checked yet: SMTP STARTTLS comes in the next version.",
            disc.mx.iter().filter(|m| m.provider.is_none()).map(|m| m.name.clone()).collect::<Vec<_>>().join(", ")));
    }
    let reach = eps.iter().filter(|e| e.error.is_none()).count();
    let pq = eps.iter().filter(|e| e.error.is_none() && e.pq).count();
    let run = EngineRun { name: "rot8 discovery + TLS probe (rustls + aws-lc-rs)".into(), what: "Outside".into(), status: "ok".into(), items: eps.len(), secs: t.elapsed().as_secs_f32(), note: String::new(), target: domain.into(),
        detail: format!("{pq} of {reach} reachable endpoints offer hybrid post-quantum key exchange{}", if eps.len() > reach { format!("; {} did not answer", eps.len() - reach) } else { String::new() }), ..Default::default() };
    (eps, findings, run, notes)
}

pub fn build_report(target: &str, mode: &str, eps: Vec<Endpoint>, mut findings: Vec<Finding>, engines: Vec<EngineRun>, mut notes: Vec<String>, data_years: Option<f32>) -> Report {
    for e in &engines { if !e.note.is_empty() { notes.push(e.note.clone()); } }
    findings.extend(rules::endpoint_findings(&eps));
    let n = findings.len();
    let locks = rules::decide(findings, data_years);
    if data_years.is_none() { notes.push(format!("Data lifetimes not answered yet: assumed {} years, the worst case. Pass --data-years to change it.", rules::ASSUMED_YEARS)); }
    notes.push("Planning year 2030: RSA and ECC deprecated after 2030 and disallowed after 2035 (NIST IR 8547, draft).".into());
    Report { target: target.into(), when: now_string(), mode: mode.into(), counts: rules::counts(&locks), score: rules::score(&locks), endpoints: eps, locks, findings: n, engines, notes }
}

fn write_out(r: &Report, out: &PathBuf) -> anyhow::Result<()> {
    std::fs::create_dir_all(out)?;
    std::fs::write(out.join("rot8-report.html"), report::html(r, false))?;
    std::fs::write(out.join("rot8-report.json"), serde_json::to_string_pretty(r)?)?;
    std::fs::write(out.join("rot8-cbom.json"), serde_json::to_string_pretty(&report::cbom(r))?)?;
    Ok(())
}

fn config_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"));
    base.join("rot8").join("config.json")
}

fn connected() -> Option<(String, String, String)> {
    // containers, Kubernetes and CI: ROT8_URL + ROT8_KEY (set by whoever runs the agent)
    if let (Ok(u), Ok(k)) = (std::env::var("ROT8_URL"), std::env::var("ROT8_KEY"))
        && !u.is_empty() && !k.is_empty() { return Some((u.trim_end_matches('/').to_string(), k, String::new())); }
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(config_path()).ok()?).ok()?;
    Some((v.get("url")?.as_str()?.to_string(), v.get("key")?.as_str()?.to_string(), v.get("workspace")?.as_str().unwrap_or("").to_string()))
}

fn save_config(base: &str, key: &str, name: &str) -> anyhow::Result<()> {
    let p = config_path();
    std::fs::create_dir_all(p.parent().unwrap())?;
    std::fs::write(&p, serde_json::to_vec_pretty(&serde_json::json!({"url": base, "key": key, "workspace": name}))?)?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?; }
    Ok(())
}

/// `rot8 login`: device flow. The dashboard shows the same code; the user confirms it there.
async fn login(url: Option<String>) -> anyhow::Result<()> {
    let base = url.or_else(|| std::env::var("ROT8_URL").ok()).unwrap_or_else(|| "https://rot8.io".into()).trim_end_matches('/').to_string();
    let host = std::process::Command::new("hostname").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    let c = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15)).build()?;
    let v: serde_json::Value = c.post(format!("{base}/api/device/start")).json(&serde_json::json!({"name": host})).send().await
        .map_err(|e| anyhow::anyhow!("could not reach {base}: {e}"))?.json().await?;
    let (code, uc, verify) = (v["device_code"].as_str().unwrap_or("").to_string(), v["user_code"].as_str().unwrap_or(""), v["verify_url"].as_str().unwrap_or(""));
    anyhow::ensure!(!code.is_empty(), "the dashboard did not start a login");
    println!("\n  Confirm this code in your browser:  \x1b[1m{uc}\x1b[0m\n  {verify}\n");
    let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    let _ = std::process::Command::new(opener).arg(verify).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
    let interval = v["interval"].as_u64().unwrap_or(2);
    for _ in 0..(900 / interval) {
        tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        let p: serde_json::Value = match c.post(format!("{base}/api/device/poll")).json(&serde_json::json!({"device_code": code})).send().await { Ok(r) => r.json().await.unwrap_or_default(), Err(_) => continue };
        match p["status"].as_str().unwrap_or("") {
            "approved" => {
                let (key, ws) = (p["key"].as_str().unwrap_or(""), p["workspace"].as_str().unwrap_or("your workspace"));
                save_config(&base, key, ws)?;
                println!("  Connected to {ws}. Every scan from this machine now streams to {base}.\n  Try: rot8 scan --domain yourcompany.com --repos .\n");
                return Ok(());
            }
            "denied" => anyhow::bail!("the login was refused in the browser"),
            "expired" => anyhow::bail!("the code expired; run rot8 login again"),
            _ => {}
        }
    }
    anyhow::bail!("timed out waiting for the browser")
}

/// `rot8 connect`: checks the key with the dashboard, then saves it (readable by this user only).
async fn connect(url: &str, key: &str) -> anyhow::Result<()> {
    let base = url.trim_end_matches('/');
    let res = reqwest::Client::new().get(format!("{base}/api/workspace")).bearer_auth(key).send().await?;
    anyhow::ensure!(res.status().is_success(), "the dashboard at {base} did not accept this key");
    let v: serde_json::Value = res.json().await?;
    let name = v.get("name").and_then(|n| n.as_str()).unwrap_or("workspace").to_string();
    let p = config_path();
    std::fs::create_dir_all(p.parent().unwrap())?;
    std::fs::write(&p, serde_json::to_vec_pretty(&serde_json::json!({"url": base, "key": key, "workspace": name}))?)?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?; }
    println!("\n  Connected to {name} at {base}.\n  Every scan from this machine now uploads its inventory automatically: algorithms, key sizes,\n  hostnames, file paths and rules. Never keys, never code. Skip one run with --no-upload; stop with rot8 disconnect.\n");
    Ok(())
}

/// The repository's origin, without any credentials: "github.com/org/repo". Empty if none.
fn git_remote(repo: &std::path::Path) -> String {
    let Ok(cfg) = std::fs::read_to_string(repo.join(".git").join("config")) else { return String::new() };
    let url = cfg.lines().map(str::trim).find_map(|l| l.strip_prefix("url = ")).unwrap_or("").to_string();
    let url = url.trim_start_matches("https://").trim_start_matches("http://").trim_start_matches("ssh://");
    let url = url.rsplit_once('@').map(|(_, h)| h).unwrap_or(url).replacen(':', "/", 1).trim_end_matches(".git").to_string();
    if url.is_empty() { String::new() } else { format!("Hosted at {url}") }
}

/// postgres://host:5432, postgresql://, mysql://, mariadb://, redis://, rediss://, mongodb://  → (host, label, port, kind)
fn parse_db(u: &str) -> Option<(String, String, u16, &'static str)> {
    let (scheme, rest) = u.split_once("://")?;
    let (kind, default_port) = match scheme.to_lowercase().as_str() {
        "postgres" | "postgresql" => ("PostgreSQL", 5432), "mysql" | "mariadb" => ("MySQL", 3306),
        "redis" | "rediss" => ("Redis", 6379), "mongodb" => ("MongoDB", 27017), _ => return None,
    };
    let hostport = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest).split(['/', '?']).next()?;
    let (host, port) = match hostport.rsplit_once(':') { Some((h, p)) => (h.to_string(), p.parse().ok()?), None => (hostport.to_string(), default_port) };
    if host.is_empty() { return None; }
    Some((host.clone(), format!("{scheme}://{host}:{port}"), port, kind))
}

fn run_files(engines: &[EngineRun]) -> usize {
    engines.iter().rev().find(|e| e.name.starts_with("rot8 file scan")).map(|e| e.items).unwrap_or(0)
}

fn engine_event(run: &EngineRun, target: &str, findings: usize) {
    progress::emit(serde_json::json!({"t": "engine", "name": run.name, "what": run.what, "target": target, "items": run.items, "status": run.status, "findings": findings}));
}

/// Opens a live view when the results will be uploaded without asking: a connected machine, or --upload --yes.
async fn go_live(target: &str, mode: &str, upload: &Option<String>, key: &Option<String>, yes: bool, no_upload: bool) -> Option<progress::Live> {
    if no_upload { return None; }
    let (url, k) = match (upload, key, connected()) {
        (Some(u), Some(k), _) if yes => (u.trim_end_matches('/').to_string(), k.clone()),
        (None, _, Some((u, k, _))) => (u, k),
        _ => return None,
    };
    let live = progress::start(&url, &k, target, mode).await?;
    println!("  Watch live: {}\n", live.link);
    Some(live)
}

/// After a scan: an explicit --upload asks first (unless --yes); a connected machine uploads automatically.
async fn deliver(r: &Report, upload: Option<String>, key: Option<String>, yes: bool, no_upload: bool, live: Option<progress::Live>) -> anyhow::Result<()> {
    let run = live.as_ref().map(|l| l.run.clone());
    if let Some(l) = live { l.finish().await; }
    if no_upload { return Ok(()); }
    if let Some(u) = upload { return send(r, &u, key.as_deref(), yes, run.as_deref()).await; }
    if let Some((url, key, ws)) = connected() {
        println!("  Uploading to {} (connected workspace; --no-upload to skip)", if ws.is_empty() { url.clone() } else { ws });
        return send(r, &url, Some(&key), true, run.as_deref()).await;
    }
    println!("  Not uploaded: this machine is not connected to a dashboard (rot8 connect --url ... --key ...).\n");
    Ok(())
}

/// Opt-in upload of the inventory. Code snippets are removed first; keys are never in a report.
async fn send(r: &Report, url: &str, key: Option<&str>, yes: bool, run: Option<&str>) -> anyhow::Result<()> {
    let key = key.ok_or_else(|| anyhow::anyhow!("--upload needs --key (your workspace upload key)"))?;
    let mut r = r.clone();
    for l in r.locks.iter_mut() { if l.id.starts_with("code:") { l.extra = None; } }
    if !yes {
        println!("  Upload to {url}: {} locks and {} endpoints. Algorithms, key sizes, hostnames, file paths and rules. No keys, no code.", r.locks.len(), r.endpoints.len());
        use std::io::Write;
        print!("  Send it? [y/N] ");
        std::io::stdout().flush().ok();
        let mut a = String::new();
        std::io::stdin().read_line(&mut a)?;
        if !a.trim().eq_ignore_ascii_case("y") { println!("  Not sent.\n"); return Ok(()); }
    }
    let base = url.trim_end_matches('/');
    let mut req = reqwest::Client::new().post(format!("{base}/api/upload")).bearer_auth(key).json(&r);
    if let Some(run) = run { req = req.header("x-rot8-run", run); }
    let res = req.send().await?;
    let v: serde_json::Value = res.json().await.unwrap_or_default();
    match v.get("dashboard").and_then(|d| d.as_str()) {
        Some(d) => println!("  Uploaded. Dashboard: {base}{d}\n"),
        None => println!("  Upload failed: {}\n", v.get("error").and_then(|e| e.as_str()).unwrap_or("no answer")),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    match Cli::parse().cmd {
        Cmd::Check { domain, hosts, ssh, no_ct, limit, data_years, upload, key, yes, no_upload, out } => {
            let d = discover::clean(&domain);
            anyhow::ensure!(discover::valid_domain(&d), "not a domain: {domain}");
            term::header("check");
            term::start_spinner();
            let live = go_live(&d, "check", &upload, &key, yes, no_upload).await;
            progress::emit(serde_json::json!({"t": "plan", "domain": d, "repos": [], "images": []}));
            let (eps, f, run, notes) = outside(&d, &hosts, &ssh, !no_ct, limit).await;
            term::engine(&run);
            let r = build_report(&d, "check", eps, f, vec![run], notes, data_years);
            write_out(&r, &out)?;
            term::summary(&r, &out.display().to_string());
            deliver(&r, upload, key, yes, no_upload, live).await?;
        }
        Cmd::Scan { domain, repos, mut images, dbs, kubernetes, all_repo_images, hosts, ssh, no_ct, limit, data_years, upload, key, yes, no_upload, out } => {
            term::header("scan");
            term::start_spinner();
            let mut eps = vec![];
            let mut engines = vec![];
            let mut notes = vec![];
            let mut outside_findings = vec![];
            let domain = domain.or_else(|| std::env::var("ROT8_DOMAIN").ok().filter(|d| !d.is_empty()));
            // databases to check: given with --db, plus what the cluster runs
            let mut db_targets: Vec<(String, String, u16, &'static str)> = vec![];
            for d in &dbs { match parse_db(d) { Some(t) => db_targets.push(t), None => anyhow::bail!("not a database address: {d} (try postgres://host:5432)") } }
            let mut tls_services: Vec<(String, u16)> = vec![];
            if kubernetes {
                let k = kube::discover().await?;
                notes.push(format!("Kubernetes: {} namespaces, {} images in use, {} services with TLS or database ports.", k.namespaces, k.images.len(), k.services.len()));
                for i in k.images { if !images.contains(&i) { images.push(i); } }
                for s in k.services {
                    match s.db { Some(kind) => db_targets.push((s.host.clone(), kind.to_string(), s.port, kind)), None => tls_services.push((s.host, s.port)) }
                }
            }
            // images the repositories use: database images by default, every image with --all-repo-images
            for repo in &repos {
                for i in files::referenced_images(repo) {
                    if (all_repo_images || files::db_kind_of_image(&i).is_some()) && !images.contains(&i) {
                        notes.push(format!("{i} is referenced in {}{}; scanned as an image.", repo.display(), files::db_kind_of_image(&i).map(|k| format!(" ({k} database)")).unwrap_or_default()));
                        images.push(i);
                    }
                }
            }
            const MAX_IMAGES: usize = 40;
            if images.len() > MAX_IMAGES { notes.push(format!("{} images found; the first {MAX_IMAGES} were scanned.", images.len())); images.truncate(MAX_IMAGES); }
            let target = domain.clone().map(|d| discover::clean(&d)).unwrap_or_else(|| if kubernetes { "Kubernetes cluster".into() } else {
                repos.first().map(|p| p.display().to_string()).or_else(|| images.first().cloned()).or_else(|| db_targets.first().map(|d| d.0.clone())).unwrap_or_default() });
            let live = go_live(&target, "scan", &upload, &key, yes, no_upload).await;
            progress::emit(serde_json::json!({"t": "plan", "domain": domain.as_ref().map(|d| discover::clean(d)),
                "repos": repos.iter().map(|r| r.display().to_string()).collect::<Vec<_>>(), "images": images,
                "dbs": db_targets.iter().map(|d| serde_json::json!({"host": d.0, "port": d.2, "kind": d.3})).collect::<Vec<_>>()}));
            if let Some(d) = &domain {
                let d = discover::clean(d);
                anyhow::ensure!(discover::valid_domain(&d), "not a domain: {d}");
                let (e, f, run, n) = outside(&d, &hosts, &ssh, !no_ct, limit).await;
                term::engine(&run);
                eps = e; engines.push(run); notes.extend(n); outside_findings = f;
            }
            if !db_targets.is_empty() || !tls_services.is_empty() {
                let t = Instant::now();
                progress::emit(serde_json::json!({"t": "stage", "id": "dbs", "status": "start", "label": format!("Checking {} databases and {} internal TLS services", db_targets.len(), tls_services.len())}));
                progress::emit(serde_json::json!({"t": "now", "text": format!("Checking {} databases", db_targets.len()), "sub": "PostgreSQL and MySQL switch to TLS inside their protocol; Redis and MongoDB use TLS directly"}));
                let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
                let mut tasks = vec![];
                for (host, _, port, kind) in db_targets.clone() {
                    let sem = sem.clone();
                    tasks.push(tokio::spawn(async move {
                        let _p = sem.acquire().await;
                        let pre = match kind { "PostgreSQL" => tls::Prelude::Postgres, "MySQL" => tls::Prelude::Mysql, _ => tls::Prelude::None };
                        tls::probe_with(&host, port, pre, kind).await
                    }));
                }
                for (host, port) in tls_services.clone() {
                    let sem = sem.clone();
                    tasks.push(tokio::spawn(async move { let _p = sem.acquire().await; tls::probe(&host, port).await }));
                }
                let mut n = 0;
                for task in tasks {
                    if let Ok(e) = task.await {
                        progress::emit(serde_json::json!({"t": "endpoint", "host": e.host, "port": e.port, "protocol": e.protocol, "kx": e.kx, "pq": e.pq,
                            "provider": null, "error": e.error, "db": e.db, "plaintext": e.plaintext}));
                        eps.push(e); n += 1;
                    }
                }
                let run = EngineRun { name: "rot8 database and service TLS check".into(), what: "Databases".into(), status: "ok".into(), items: n, secs: t.elapsed().as_secs_f32(),
                    target: "databases and internal services".into(), ..Default::default() };
                term::engine(&run);
                engines.push(run);
                progress::emit(serde_json::json!({"t": "stage", "id": "dbs", "status": "done"}));
            }
            let mut findings = outside_findings;
            if !repos.is_empty() { progress::emit(serde_json::json!({"t": "stage", "id": "repos", "status": "start", "label": format!("Scanning {} repositories", repos.len())})); }
            for repo in &repos {
                let t = Instant::now();
                progress::emit(serde_json::json!({"t": "repo", "target": repo.display().to_string(), "status": "start"}));
                progress::emit(serde_json::json!({"t": "now", "text": format!("Scanning {}", repo.display()), "sub": "Keys, certificates, TLS and SSH configs, RSA and ECC in code"}));
                let (f, nfiles) = files::scan_dir(repo, "Repo");
                let run = EngineRun { name: "rot8 file scan (keys, certs, configs, code)".into(), what: "Code".into(), status: "ok".into(), items: nfiles, secs: t.elapsed().as_secs_f32(), note: String::new(), target: repo.display().to_string(), detail: git_remote(repo), ..Default::default() };
                term::engine(&run);
                engine_event(&run, &repo.display().to_string(), f.len());
                let nf = f.len();
                findings.extend(f); engines.push(run);
                let (tf, trun) = engines::theia("dir", &repo.display().to_string()).await;
                term::engine(&trun);
                engine_event(&trun, &repo.display().to_string(), tf.len());
                progress::emit(serde_json::json!({"t": "repo", "target": repo.display().to_string(), "status": "done", "files": run_files(&engines), "remote": git_remote(repo),
                    "findings": nf + tf.len(), "assets": trun.items, "left_out": trun.left_out, "theia": trun.status}));
                findings.extend(tf); engines.push(trun);
            }
            if !repos.is_empty() { progress::emit(serde_json::json!({"t": "stage", "id": "repos", "status": "done"})); }
            if !images.is_empty() { progress::emit(serde_json::json!({"t": "stage", "id": "images", "status": "start", "label": format!("Scanning {} container images", images.len())})); }
            for img in &images {
                let t = Instant::now();
                progress::emit(serde_json::json!({"t": "image", "target": img, "status": "start"}));
                progress::emit(serde_json::json!({"t": "now", "text": format!("Reading {img}"), "sub": "Package list from the registry, then crypto assets with cbomkit-theia"}));
                let (info, (tf, trun)) = tokio::join!(imageinfo::inspect(img), engines::theia("image", img));
                let irun = EngineRun { name: "rot8 image check (TLS library)".into(), what: "Image".into(), items: info.tls.len(),
                    status: match &info.error { Some(e) => format!("failed: {e}"), None => "ok".into() }, secs: t.elapsed().as_secs_f32(),
                    target: img.clone(), detail: if info.os.is_empty() { info.summary.clone() } else { format!("{} · {}", info.os, info.summary) }, ..Default::default() };
                term::engine(&irun);
                if info.error.is_none() && !term::live() { println!("              {}", irun.detail); }
                engine_event(&irun, img, usize::from(info.capable.is_some()));
                if let Some(capable) = info.capable {
                    findings.push(Finding { key: format!("imgtls:{img}"), title: img.clone(), what: "TLS library in the image".into(),
                        algorithm: if info.lib.is_empty() { "bundled".into() } else { info.lib.clone() },
                        place: Place { kind: "Image".into(), path: format!("{img} · package database"), how: "rot8 image check".into() },
                        internet_facing: false, class: Class::ImageTls { capable, summary: info.summary.clone() }, extra: Some(irun.detail.clone()) });
                }
                engines.push(irun);
                term::engine(&trun);
                engine_event(&trun, img, tf.len());
                progress::emit(serde_json::json!({"t": "image", "target": img, "status": "done", "os": info.os, "lib": info.lib, "capable": info.capable,
                    "summary": info.summary, "error": info.error, "assets": trun.items, "left_out": trun.left_out, "theia": trun.status, "mb": info.bytes / 1_000_000}));
                findings.extend(tf); engines.push(trun);
            }
            if !images.is_empty() { progress::emit(serde_json::json!({"t": "stage", "id": "images", "status": "done"})); }
            progress::emit(serde_json::json!({"t": "stage", "id": "rank", "status": "start", "label": "Merging findings and ranking locks"}));
            let r = build_report(&target, "scan", eps, findings, engines, notes, data_years);
            write_out(&r, &out)?;
            term::summary(&r, &out.display().to_string());
            deliver(&r, upload, key, yes, no_upload, live).await?;
        }
        Cmd::Serve { port, bind, data } => server::run(port, &bind, &data).await?,
        Cmd::Connect { url, key } => connect(&url, &key).await?,
        Cmd::Login { url } => login(url).await?,
        Cmd::Disconnect => {
            let p = config_path();
            if p.exists() { std::fs::remove_file(&p)?; println!("\n  Disconnected. Scans will no longer upload.\n"); } else { println!("\n  Not connected.\n"); }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_database_addresses() {
        assert_eq!(super::parse_db("postgres://app:pw@db.internal:6543/orders"), Some(("db.internal".into(), "postgres://db.internal:6543".into(), 6543, "PostgreSQL")));
        assert_eq!(super::parse_db("mysql://db.internal").map(|d| d.2), Some(3306));
        assert_eq!(super::parse_db("rediss://cache:6380").map(|d| d.3), Some("Redis"));
        assert!(super::parse_db("http://x").is_none());
    }
}

#[cfg(test)]
#[path = "tests/main.rs"]
mod suite;
