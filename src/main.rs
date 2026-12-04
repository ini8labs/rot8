//! rot8: find every RSA and elliptic-curve lock, rank it, and say how to rotate it.
mod auth;
mod dash;
mod discover;
mod live;
mod onboard;
mod progress;
mod engines;
mod reach;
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
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(name = "rot8", version, about = "Post-quantum readiness: find every RSA and elliptic-curve lock, then rotate it. By INI8 Labs.")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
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
        /// Dashboard address, e.g. https://rot8.ini8labs.tech or http://localhost:8088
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
        /// Dashboard address (default: $ROT8_URL, else https://rot8.ini8labs.tech)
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

/// How a host is dialled: by name (any reach: the system resolves it, as a browser would), or, on
/// the website, only to its vetted public addresses, IPv4 first (None: nothing allowed, not probed).
fn dial(h: &discover::HostInfo, reach: reach::Reach) -> Option<Option<Vec<std::net::IpAddr>>> {
    match reach {
        reach::Reach::Any => Some(None),
        reach::Reach::PublicOnly => {
            let mut ips = reach.vet(&h.ips);
            ips.sort_by_key(|ip| ip.is_ipv6());
            (!ips.is_empty()).then_some(Some(ips))
        }
    }
}

async fn probe_all(hosts: &[discover::HostInfo], reach: reach::Reach) -> Vec<Endpoint> {
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    let mut tasks = vec![];
    for h in hosts.iter().cloned() {
        let Some(addrs) = dial(&h, reach) else { continue };
        let sem = sem.clone();
        tasks.push(tokio::spawn(async move {
            let _p = sem.acquire().await;
            let mut e = match &addrs { None => tls::probe(&h.name, 443).await, Some(ips) => tls::probe_at(&h.name, ips, 443).await };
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
/// `reach` is `Any` for the CLI (users check their own networks) and `PublicOnly` for the website.
pub async fn outside(domain: &str, extra: &[String], ssh_hosts: &[String], use_osint: bool, limit: usize, reach: reach::Reach) -> (Vec<Endpoint>, Vec<Finding>, EngineRun, Vec<String>) {
    let t = Instant::now();
    progress::emit(serde_json::json!({"t": "stage", "id": "discovery", "status": "start", "label": format!("Finding public hostnames for {domain}")}));
    progress::emit(serde_json::json!({"t": "now", "text": format!("Finding public hostnames for {domain}"), "sub": "Certificate logs, passive DNS, 300 common names, the site's own links"}));
    let disc = discover::discover(domain, extra, use_osint, reach).await;
    let mut hosts = disc.hosts.clone();
    let skipped = hosts.len().saturating_sub(limit);
    hosts.truncate(limit);
    progress::emit(serde_json::json!({"t": "hosts", "count": hosts.len(), "candidates": disc.candidates}));
    progress::emit(serde_json::json!({"t": "stage", "id": "discovery", "status": "done"}));
    progress::emit(serde_json::json!({"t": "stage", "id": "endpoints", "status": "start", "label": format!("Handshakes with {} hosts", hosts.len())}));
    progress::emit(serde_json::json!({"t": "now", "text": format!("Checking {} public endpoints of {domain}", hosts.len()), "sub": "Two TLS handshakes each: hybrid post-quantum only, then classical"}));
    let mut eps = probe_all(&hosts, reach).await;
    // second round: names listed inside the certificates we just saw
    let seen: std::collections::BTreeSet<String> = disc.hosts.iter().map(|h| h.name.clone()).collect();
    let sans: Vec<String> = eps.iter().filter_map(|e| e.cert.as_ref()).flat_map(|c| c.sans.clone())
        .filter(|n| !n.starts_with('*') && !seen.contains(n)).collect::<std::collections::BTreeSet<_>>().into_iter().take(limit.saturating_sub(hosts.len())).collect();
    let more = discover::resolve_more(domain, &sans, reach).await;
    let n_more = more.len();
    eps.extend(probe_all(&more, reach).await);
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
    notes.push(format!("Hostnames: {} candidate names, {} resolved ({src}){}{}{}{}.", disc.candidates, disc.hosts.len(),
        if n_more > 0 { format!(", plus {n_more} from certificate names") } else { String::new() },
        if disc.not_public > 0 { format!("; {} resolved only to private or reserved addresses and were not checked", disc.not_public) } else { String::new() },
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
    config_path_from(std::env::var_os("XDG_CONFIG_HOME"), std::env::var_os("HOME"))
}

/// $XDG_CONFIG_HOME/rot8/config.json, else $HOME/.config/rot8/config.json. As the XDG spec says, an
/// empty or relative XDG_CONFIG_HOME is ignored (it would put the upload key in the working directory).
fn config_path_from(xdg: Option<std::ffi::OsString>, home: Option<std::ffi::OsString>) -> PathBuf {
    let base = xdg.map(PathBuf::from).filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(home.unwrap_or_default()).join(".config"));
    base.join("rot8").join("config.json")
}

fn connected() -> Option<(String, String, String)> {
    connected_from(std::env::var("ROT8_URL").ok(), std::env::var("ROT8_KEY").ok(), &config_path())
}

/// The workspace this machine uploads to: (url, key, workspace name). ROT8_URL + ROT8_KEY win (containers,
/// Kubernetes and CI, set by whoever runs the agent); otherwise the file `rot8 connect` / `rot8 login` saved.
fn connected_from(env_url: Option<String>, env_key: Option<String>, cfg: &Path) -> Option<(String, String, String)> {
    if let (Some(u), Some(k)) = (env_url, env_key)
        && !u.is_empty() && !k.is_empty() { return Some((u.trim_end_matches('/').to_string(), k, String::new())); }
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(cfg).ok()?).ok()?;
    let (url, key) = (v.get("url")?.as_str()?, v.get("key")?.as_str()?);
    if url.is_empty() || key.is_empty() { return None; }
    Some((url.trim_end_matches('/').to_string(), key.to_string(), v.get("workspace").and_then(|w| w.as_str()).unwrap_or("").to_string()))
}

fn save_config(base: &str, key: &str, name: &str) -> anyhow::Result<()> {
    save_config_to(&config_path(), base, key, name)
}

/// Writes the connection file, readable by this user only. On Unix the file is created 0600, so the key
/// is never readable by others, not even for a moment.
fn save_config_to(p: &Path, base: &str, key: &str, name: &str) -> anyhow::Result<()> {
    use std::io::Write;
    if let Some(dir) = p.parent() { std::fs::create_dir_all(dir)?; }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; o.mode(0o600); }
    let mut f = o.open(p)?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; f.set_permissions(std::fs::Permissions::from_mode(0o600))?; }
    f.write_all(&serde_json::to_vec_pretty(&serde_json::json!({"url": base, "key": key, "workspace": name}))?)?;
    Ok(())
}

/// `rot8 disconnect`: forgets the saved workspace. Ok(false) when there was nothing to forget.
fn disconnect_at(p: &Path) -> anyhow::Result<bool> {
    if !p.exists() { return Ok(false); }
    std::fs::remove_file(p)?;
    Ok(true)
}

/// The dashboard `rot8 login` talks to: --url, else $ROT8_URL, else https://rot8.ini8labs.tech (no trailing slash).
fn login_base(flag: Option<String>, env: Option<String>) -> String {
    flag.filter(|u| !u.is_empty()).or_else(|| env.filter(|u| !u.is_empty())).unwrap_or_else(|| "https://rot8.ini8labs.tech".into()).trim_end_matches('/').to_string()
}

/// One answer of the dashboard while `rot8 login` waits for the browser.
#[derive(Debug, PartialEq)]
enum Poll {
    Approved { key: String, workspace: String },
    Denied,
    Expired,
    Pending,
}

fn poll_status(p: &serde_json::Value) -> anyhow::Result<Poll> {
    Ok(match p["status"].as_str().unwrap_or("") {
        "approved" => {
            let key = p["key"].as_str().unwrap_or("");
            anyhow::ensure!(!key.is_empty(), "the dashboard approved the login but sent no key; run rot8 login again");
            Poll::Approved { key: key.to_string(), workspace: p["workspace"].as_str().unwrap_or("your workspace").to_string() }
        }
        "denied" => Poll::Denied,
        "expired" => Poll::Expired,
        _ => Poll::Pending,
    })
}

/// `rot8 login`: device flow. The dashboard shows the same code; the user confirms it there.
async fn login(url: Option<String>) -> anyhow::Result<()> {
    let base = login_base(url, std::env::var("ROT8_URL").ok());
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
        match poll_status(&p)? {
            Poll::Approved { key, workspace: ws } => {
                save_config(&base, &key, &ws)?;
                println!("  Connected to {ws}. Every scan from this machine now streams to {base}.\n  Try: rot8 scan --domain yourcompany.com --repos .\n");
                return Ok(());
            }
            Poll::Denied => anyhow::bail!("the login was refused in the browser"),
            Poll::Expired => anyhow::bail!("the code expired; run rot8 login again"),
            Poll::Pending => {}
        }
    }
    anyhow::bail!("timed out waiting for the browser")
}

/// `rot8 connect`: checks the key with the dashboard, then saves it (readable by this user only).
async fn connect(url: &str, key: &str) -> anyhow::Result<()> {
    let (name, base) = connect_to(url, key, &config_path()).await?;
    println!("\n  Connected to {name} at {base}.\n  Every scan from this machine now uploads its inventory automatically: algorithms, key sizes,\n  hostnames, file paths and rules. Never keys, never code. Skip one run with --no-upload; stop with rot8 disconnect.\n");
    Ok(())
}

/// Checks `key` with the dashboard at `url` and saves the connection to `cfg`: (workspace name, base url).
async fn connect_to(url: &str, key: &str, cfg: &Path) -> anyhow::Result<(String, String)> {
    let base = url.trim_end_matches('/');
    let res = reqwest::Client::new().get(format!("{base}/api/workspace")).bearer_auth(key).send().await?;
    anyhow::ensure!(res.status().is_success(), "the dashboard at {base} did not accept this key");
    let v: serde_json::Value = res.json().await?;
    let name = v.get("name").and_then(|n| n.as_str()).unwrap_or("workspace").to_string();
    save_config_to(cfg, base, key, &name)?;
    Ok((name, base.to_string()))
}

/// The repository's origin, without any credentials: "Hosted at github.com/org/repo". Empty if none.
fn git_remote(repo: &Path) -> String {
    let Ok(cfg) = std::fs::read_to_string(repo.join(".git").join("config")) else { return String::new() };
    let url = remote_label(&origin_url(&cfg).unwrap_or_default());
    if url.is_empty() { String::new() } else { format!("Hosted at {url}") }
}

/// The url of [remote "origin"] in a git config, else of the first remote. Submodule urls are not remotes.
fn origin_url(cfg: &str) -> Option<String> {
    let (mut section, mut first) = ("", None);
    for l in cfg.lines().map(str::trim) {
        if l.starts_with('[') { section = l; continue; }
        let Some(u) = l.strip_prefix("url").map(str::trim_start).and_then(|r| r.strip_prefix('=')).map(str::trim) else { continue };
        if section == "[remote \"origin\"]" { return Some(u.to_string()); }
        if first.is_none() && section.starts_with("[remote ") { first = Some(u.to_string()); }
    }
    first
}

/// "github.com/org/repo" for a remote url: no scheme, no credentials, no port.
/// URL form (https://, ssh://, git://) and scp form (git@host:org/repo) both work.
fn remote_label(url: &str) -> String {
    let url = url.trim();
    let (has_scheme, rest) = match url.split_once("://") { Some((_, r)) => (true, r), None => (false, url) };
    // everything up to the last '@' is user and password: never kept
    let rest = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
    let out = if has_scheme {
        let (host, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, String::new()));
        let host = match host.rsplit_once(':') { Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h, _ => host };
        format!("{host}{path}")
    } else {
        rest.replacen(':', "/", 1)
    };
    out.trim_end_matches('/').trim_end_matches(".git").to_string()
}

/// postgres://host:5432, postgresql://, mysql://, mariadb://, redis://, rediss://, mongodb://  → (host, label, port, kind).
/// Credentials are dropped. An IPv6 address is written in brackets (postgres://[fd00::5]:5432) and comes back without them.
fn parse_db(u: &str) -> Option<(String, String, u16, &'static str)> {
    let (scheme, rest) = u.split_once("://")?;
    let (kind, default_port) = match scheme.to_lowercase().as_str() {
        "postgres" | "postgresql" => ("PostgreSQL", 5432), "mysql" | "mariadb" => ("MySQL", 3306),
        "redis" | "rediss" => ("Redis", 6379), "mongodb" => ("MongoDB", 27017), _ => return None,
    };
    let hostport = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest).split(['/', '?']).next()?;
    let (host, port) = match hostport.strip_prefix('[') {
        Some(v6) => {
            let (h, after) = v6.split_once(']')?;
            (h.to_string(), if after.is_empty() { default_port } else { after.strip_prefix(':')?.parse().ok()? })
        }
        None => match hostport.rsplit_once(':') { Some((h, p)) => (h.to_string(), p.parse().ok()?), None => (hostport.to_string(), default_port) },
    };
    if host.is_empty() || host.contains(['[', ']']) || host.chars().any(|c| c.is_whitespace() || c.is_control()) { return None; }
    let shown = if host.contains(':') { format!("[{host}]") } else { host.clone() };
    Some((host, format!("{scheme}://{shown}:{port}"), port, kind))
}

/// How a database asks for TLS before the handshake.
fn prelude_for(kind: &str) -> tls::Prelude {
    match kind { "PostgreSQL" => tls::Prelude::Postgres, "MySQL" => tls::Prelude::Mysql, _ => tls::Prelude::None }
}

const MAX_IMAGES: usize = 40;

/// Adds the images the repositories reference: database images, or every image with `all`. Then keeps
/// at most MAX_IMAGES. Each addition and the cut are explained in `notes`.
fn add_repo_images(images: &mut Vec<String>, notes: &mut Vec<String>, repos: &[PathBuf], all: bool) {
    for repo in repos {
        for i in files::referenced_images(repo) {
            if (all || files::db_kind_of_image(&i).is_some()) && !images.contains(&i) {
                notes.push(format!("{i} is referenced in {}{}; scanned as an image.", repo.display(), files::db_kind_of_image(&i).map(|k| format!(" ({k} database)")).unwrap_or_default()));
                images.push(i);
            }
        }
    }
    if images.len() > MAX_IMAGES { notes.push(format!("{} images found; the first {MAX_IMAGES} were scanned.", images.len())); images.truncate(MAX_IMAGES); }
}

/// What a scan is called: the domain, else the cluster, else the first repository, image or database.
fn scan_target(domain: Option<&str>, kubernetes: bool, repos: &[PathBuf], images: &[String], dbs: &[(String, String, u16, &'static str)]) -> String {
    domain.map(discover::clean).unwrap_or_else(|| if kubernetes { "Kubernetes cluster".into() } else {
        repos.first().map(|p| p.display().to_string()).or_else(|| images.first().cloned()).or_else(|| dbs.first().map(|d| d.0.clone())).unwrap_or_default() })
}

fn run_files(engines: &[EngineRun]) -> usize {
    engines.iter().rev().find(|e| e.name.starts_with("rot8 file scan")).map(|e| e.items).unwrap_or(0)
}

fn engine_event(run: &EngineRun, target: &str, findings: usize) {
    progress::emit(serde_json::json!({"t": "engine", "name": run.name, "what": run.what, "target": target, "items": run.items, "status": run.status, "findings": findings}));
}

/// Where a live view streams to, if anywhere: (dashboard url, key). Only when the results will be uploaded
/// without asking: --upload with --key and --yes, or (with no --upload at all) a connected machine.
fn live_target(upload: &Option<String>, key: &Option<String>, yes: bool, no_upload: bool, connected: impl FnOnce() -> Option<(String, String, String)>) -> Option<(String, String)> {
    if no_upload { return None; }
    match (upload, key) {
        (Some(u), Some(k)) if yes => Some((u.trim_end_matches('/').to_string(), k.clone())),
        (None, _) => connected().map(|(u, k, _)| (u, k)),
        _ => None,
    }
}

/// Opens a live view when the results will be uploaded without asking: a connected machine, or --upload --yes.
async fn go_live(target: &str, mode: &str, upload: &Option<String>, key: &Option<String>, yes: bool, no_upload: bool) -> Option<progress::Live> {
    let (url, k) = live_target(upload, key, yes, no_upload, connected)?;
    let live = progress::start(&url, &k, target, mode).await?;
    println!("  Watch live: {}\n", live.link);
    Some(live)
}

/// After a scan: an explicit --upload asks first (unless --yes); a connected machine uploads automatically.
async fn deliver(r: &Report, upload: Option<String>, key: Option<String>, yes: bool, no_upload: bool, live: Option<progress::Live>) -> anyhow::Result<()> {
    deliver_with(r, upload, key, yes, no_upload, live, connected).await
}

async fn deliver_with(r: &Report, upload: Option<String>, key: Option<String>, yes: bool, no_upload: bool, live: Option<progress::Live>,
                      connected: impl FnOnce() -> Option<(String, String, String)>) -> anyhow::Result<()> {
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

/// The answer to "Send it? [y/N]": y or yes, in any case. Anything else, including nothing, is no.
fn confirmed(answer: &str) -> bool {
    let a = answer.trim();
    a.eq_ignore_ascii_case("y") || a.eq_ignore_ascii_case("yes")
}

/// What is uploaded: the report without code snippets (keys are never in a report).
fn upload_copy(r: &Report) -> Report {
    let mut r = r.clone();
    for l in r.locks.iter_mut() { if l.id.starts_with("code:") { l.extra = None; } }
    r
}

/// Opt-in upload of the inventory. Code snippets are removed first; keys are never in a report.
/// A refused upload is an error, so scripts and CI see a failed exit code.
async fn send(r: &Report, url: &str, key: Option<&str>, yes: bool, run: Option<&str>) -> anyhow::Result<()> {
    let key = key.ok_or_else(|| anyhow::anyhow!("--upload needs --key (your workspace upload key)"))?;
    let r = upload_copy(r);
    if !yes {
        println!("  Upload to {url}: {} locks and {} endpoints. Algorithms, key sizes, hostnames, file paths and rules. No keys, no code.", r.locks.len(), r.endpoints.len());
        use std::io::Write;
        print!("  Send it? [y/N] ");
        std::io::stdout().flush().ok();
        let mut a = String::new();
        std::io::stdin().read_line(&mut a)?;
        if !confirmed(&a) { println!("  Not sent.\n"); return Ok(()); }
    }
    let base = url.trim_end_matches('/');
    let mut req = reqwest::Client::new().post(format!("{base}/api/upload")).bearer_auth(key).json(&r);
    if let Some(run) = run { req = req.header("x-rot8-run", run); }
    let res = req.send().await?;
    let v: serde_json::Value = res.json().await.unwrap_or_default();
    match v.get("dashboard").and_then(|d| d.as_str()) {
        Some(d) => { println!("  Uploaded. Dashboard: {base}{d}\n"); Ok(()) }
        None => anyhow::bail!("upload to {base} failed: {}", v.get("error").and_then(|e| e.as_str()).unwrap_or("no answer")),
    }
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
            let (eps, f, run, notes) = outside(&d, &hosts, &ssh, !no_ct, limit, reach::Reach::Any).await;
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
            add_repo_images(&mut images, &mut notes, &repos, all_repo_images);
            let target = scan_target(domain.as_deref(), kubernetes, &repos, &images, &db_targets);
            let live = go_live(&target, "scan", &upload, &key, yes, no_upload).await;
            progress::emit(serde_json::json!({"t": "plan", "domain": domain.as_ref().map(|d| discover::clean(d)),
                "repos": repos.iter().map(|r| r.display().to_string()).collect::<Vec<_>>(), "images": images,
                "dbs": db_targets.iter().map(|d| serde_json::json!({"host": d.0, "port": d.2, "kind": d.3})).collect::<Vec<_>>()}));
            if let Some(d) = &domain {
                let d = discover::clean(d);
                anyhow::ensure!(discover::valid_domain(&d), "not a domain: {d}");
                let (e, f, run, n) = outside(&d, &hosts, &ssh, !no_ct, limit, reach::Reach::Any).await;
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
                        tls::probe_with(&host, port, prelude_for(kind), kind).await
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
            if disconnect_at(&config_path())? { println!("\n  Disconnected. Scans will no longer upload.\n"); } else { println!("\n  Not connected.\n"); }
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
