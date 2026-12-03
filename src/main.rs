//! rot8: find every RSA and elliptic-curve lock, rank it, and say how to rotate it.
mod dash;
mod discover;
mod engines;
mod files;
mod model;
mod report;
mod rules;
mod server;
mod ssh;
mod term;
mod tls;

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
        /// Container images to scan with cbomkit-theia (needs Docker), e.g. nginx:1.27
        #[arg(long = "images")]
        images: Vec<String>,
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
    let disc = discover::discover(domain, extra, use_osint).await;
    let mut hosts = disc.hosts.clone();
    let skipped = hosts.len().saturating_sub(limit);
    hosts.truncate(limit);
    let mut eps = probe_all(&hosts).await;
    // second round: names listed inside the certificates we just saw
    let seen: std::collections::BTreeSet<String> = disc.hosts.iter().map(|h| h.name.clone()).collect();
    let sans: Vec<String> = eps.iter().filter_map(|e| e.cert.as_ref()).flat_map(|c| c.sans.clone())
        .filter(|n| !n.starts_with('*') && !seen.contains(n)).collect::<std::collections::BTreeSet<_>>().into_iter().take(limit.saturating_sub(hosts.len())).collect();
    let more = discover::resolve_more(domain, &sans).await;
    let n_more = more.len();
    eps.extend(probe_all(&more).await);
    for h in ssh_hosts { eps.push(ssh::probe(h, 22).await); }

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
    let run = EngineRun { name: "rot8 discovery + TLS probe (rustls + aws-lc-rs)".into(), what: "Outside".into(), status: "ok".into(), items: eps.len(), secs: t.elapsed().as_secs_f32(), note: String::new() };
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
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(config_path()).ok()?).ok()?;
    Some((v.get("url")?.as_str()?.to_string(), v.get("key")?.as_str()?.to_string(), v.get("workspace")?.as_str().unwrap_or("").to_string()))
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

/// After a scan: an explicit --upload asks first (unless --yes); a connected machine uploads automatically.
async fn deliver(r: &Report, upload: Option<String>, key: Option<String>, yes: bool, no_upload: bool) -> anyhow::Result<()> {
    if no_upload { return Ok(()); }
    if let Some(u) = upload { return send(r, &u, key.as_deref(), yes).await; }
    if let Some((url, key, ws)) = connected() {
        println!("  Uploading to {} (connected workspace; --no-upload to skip)", if ws.is_empty() { url.clone() } else { ws });
        return send(r, &url, Some(&key), true).await;
    }
    println!("  Not uploaded: this machine is not connected to a dashboard (rot8 connect --url ... --key ...).\n");
    Ok(())
}

/// Opt-in upload of the inventory. Code snippets are removed first; keys are never in a report.
async fn send(r: &Report, url: &str, key: Option<&str>, yes: bool) -> anyhow::Result<()> {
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
    let res = reqwest::Client::new().post(format!("{base}/api/upload")).bearer_auth(key).json(&r).send().await?;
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
            let (eps, f, run, notes) = outside(&d, &hosts, &ssh, !no_ct, limit).await;
            term::engine(&run);
            let r = build_report(&d, "check", eps, f, vec![run], notes, data_years);
            write_out(&r, &out)?;
            term::summary(&r, &out.display().to_string());
            deliver(&r, upload, key, yes, no_upload).await?;
        }
        Cmd::Scan { domain, repos, images, hosts, ssh, no_ct, limit, data_years, upload, key, yes, no_upload, out } => {
            term::header("scan");
            let mut eps = vec![];
            let mut engines = vec![];
            let mut notes = vec![];
            let mut outside_findings = vec![];
            let target = domain.clone().map(|d| discover::clean(&d)).unwrap_or_else(|| repos.first().map(|p| p.display().to_string()).unwrap_or_default());
            if let Some(d) = &domain {
                let d = discover::clean(d);
                anyhow::ensure!(discover::valid_domain(&d), "not a domain: {d}");
                let (e, f, run, n) = outside(&d, &hosts, &ssh, !no_ct, limit).await;
                term::engine(&run);
                eps = e; engines.push(run); notes.extend(n); outside_findings = f;
            }
            let mut findings = outside_findings;
            for repo in &repos {
                let t = Instant::now();
                let (f, nfiles) = files::scan_dir(repo, "Repo");
                let run = EngineRun { name: "rot8 file scan (keys, certs, configs, code)".into(), what: "Code".into(), status: "ok".into(), items: nfiles, secs: t.elapsed().as_secs_f32(), note: String::new() };
                term::engine(&run);
                findings.extend(f); engines.push(run);
                let (tf, trun) = engines::theia("dir", &repo.display().to_string()).await;
                term::engine(&trun);
                findings.extend(tf); engines.push(trun);
            }
            for img in &images {
                let (tf, trun) = engines::theia("image", img).await;
                term::engine(&trun);
                findings.extend(tf); engines.push(trun);
            }
            let r = build_report(&target, "scan", eps, findings, engines, notes, data_years);
            write_out(&r, &out)?;
            term::summary(&r, &out.display().to_string());
            deliver(&r, upload, key, yes, no_upload).await?;
        }
        Cmd::Serve { port, bind, data } => server::run(port, &bind, &data).await?,
        Cmd::Connect { url, key } => connect(&url, &key).await?,
        Cmd::Disconnect => {
            let p = config_path();
            if p.exists() { std::fs::remove_file(&p)?; println!("\n  Disconnected. Scans will no longer upload.\n"); } else { println!("\n  Not connected.\n"); }
        }
    }
    Ok(())
}
