//! Terminal output, in the look of the Rot8 scanner design.
use crate::model::*;

const R: &str = "\x1b[0m";
const B: &str = "\x1b[1m";
const DIM: &str = "\x1b[38;5;103m";
const RED: &str = "\x1b[38;5;210m";
const AMB: &str = "\x1b[38;5;214m";
const GRN: &str = "\x1b[38;5;114m";
const SKY: &str = "\x1b[38;5;75m";
const GRY: &str = "\x1b[38;5;145m";

pub fn header(mode: &str) {
    println!("\n  {B}ROT8 0.1{R}  {DIM}post-quantum readiness {}{R}{DIM}                          by INI8 Labs{R}\n", if mode == "check" { "check" } else { "scan" });
}

pub fn engine(e: &EngineRun) {
    if live() {
        if e.status != "ok" && e.name != "cbomkit-theia" { line(&format!("  {AMB}! {} · {}: {}{R}", e.name, e.target, e.status)); }
        return;
    }
    let ok = if e.status == "ok" { format!("{GRN}✓{R}") } else { format!("{AMB}!{R}") };
    println!("  {ok} {B}{:<9}{R} {:<30} {:<18} {DIM}{}{R}", e.what, e.name, format!("{} {}", e.items, if e.what == "Outside" { "endpoints" } else if e.what == "Databases" { "targets" } else if e.name == "cbomkit-theia" { "assets" } else if e.name.starts_with("rot8 image") { "TLS packages" } else { "files" }),
             if e.status == "ok" { format!("{:.1}s", e.secs) } else { e.status.clone() });
}

pub fn summary(r: &Report, out: &str) {
    stop_spinner();
    let c = &r.counts;
    println!("\n  {B}{} findings{R}  {SKY}→{R}  {B}{} locks{R} {DIM}after merging duplicates{R}    readiness {B}{}{R}/100\n", r.findings, r.locks.len(), r.score);
    let max = [c.now, c.next, c.later, c.vendor, c.safe].into_iter().max().unwrap_or(1).max(1);
    let bar = |n: usize| "█".repeat(((n as f32 / max as f32) * 40.0).ceil() as usize);
    println!("  {RED}Rotate now  {:>5}  {}{R}", c.now, bar(c.now));
    println!("  {AMB}Next        {:>5}  {}{R}", c.next, bar(c.next));
    println!("  {GRY}Later       {:>5}  {}{R}", c.later, bar(c.later));
    if c.vendor > 0 { println!("  {GRY}Vendor      {:>5}  {}{R}", c.vendor, bar(c.vendor)); }
    println!("  {GRN}Safe        {:>5}  {}{R}", c.safe, bar(c.safe));
    let top: Vec<&Lock> = r.locks.iter().filter(|l| l.priority != Prio::Safe).take(5).collect();
    if !top.is_empty() {
        println!();
        for (i, l) in top.iter().enumerate() {
            let col = match l.priority { Prio::Now => RED, Prio::Next => AMB, _ => GRY };
            println!("  {DIM}{}{R}  {col}{:<10}{R} {B}{:<34}{R} {:<26} {SKY}{}{R}", if i == 0 { "Top" } else { "   " }, l.priority.label(),
                     trunc(&l.title, 34), trunc(&l.algorithm, 26), l.fix.to_lowercase());
        }
    }
    println!("\n  {DIM}Report{R}  {out}/rot8-report.html\n  {DIM}CBOM  {R}  {out}/rot8-cbom.json  {DIM}CycloneDX 1.6{R}\n  {DIM}JSON  {R}  {out}/rot8-report.json");
    for n in &r.notes { println!("  {DIM}{n}{R}"); }
    println!();
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}

// ------------------------------------------------------------------ live terminal progress
// On a terminal, scans print as they happen (driven by the same events as the live dashboard):
// each endpoint as its handshake finishes, one line per repository and image, and a spinner line
// with the current step. When output is a file or CI log, the plain engine lines are printed instead.
use std::io::{IsTerminal, Write};
use std::sync::{Mutex, OnceLock};

static TTY: OnceLock<bool> = OnceLock::new();
static STATUS: Mutex<Option<String>> = Mutex::new(None);
static SHOWN: Mutex<usize> = Mutex::new(0);

pub fn live() -> bool {
    *TTY.get_or_init(|| std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none())
}

fn line(s: &str) {
    let mut o = std::io::stdout().lock();
    // long lines are fine here: they are printed once, not redrawn
    let _ = write!(o, "\r\x1b[2K{s}\n");
    let _ = o.flush();
}

/// Starts the spinner (call once, from inside the runtime).
pub fn start_spinner() {
    if !live() { return; }
    tokio::spawn(async {
        const F: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        let mut i = 0;
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let st = STATUS.lock().unwrap().clone();
            let Some(s) = st else { continue };
            let mut o = std::io::stdout().lock();
            // never wider than the terminal, or the line wraps and the spinner stacks
            let cols = terminal_size::terminal_size().map(|(w, _)| w.0 as usize).unwrap_or(80);
            let w = trunc(&s, cols.saturating_sub(6).max(20));
            let _ = write!(o, "\r\x1b[2K  {SKY}{}{R} {DIM}{w}{R}", F[i % F.len()]);
            let _ = o.flush();
            i += 1;
        }
    });
}

pub fn stop_spinner() {
    *STATUS.lock().unwrap() = None;
    if live() { let mut o = std::io::stdout().lock(); let _ = write!(o, "\r\x1b[2K"); let _ = o.flush(); }
}

fn status(s: String) { *STATUS.lock().unwrap() = Some(s); }

fn pad(s: &str, n: usize) -> String {
    let c = s.chars().count();
    if c >= n { format!("{} ", trunc(s, n.saturating_sub(1))) } else { format!("{s}{}", " ".repeat(n - c)) }
}

pub fn on_event(v: &serde_json::Value) {
    if !live() { return; }
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    match s("t").as_str() {
        "now" => status(if s("sub").is_empty() { s("text") } else { format!("{} · {}", s("text"), s("sub")) }),
        "hosts" => line(&format!("  {B}Outside{R}     {} public hosts from {} candidate names", n("count"), n("candidates"))),
        "endpoint" if !s("db").is_empty() => {
            let (mark, col, what) = if !s("error").is_empty() { ("–", GRY, "no answer".to_string()) }
                else if v.get("plaintext").and_then(|x| x.as_bool()) == Some(true) { ("✗", RED, "no TLS: accepts plaintext".to_string()) }
                else if v.get("pq").and_then(|x| x.as_bool()) == Some(true) { ("✓", GRN, s("kx")) } else { ("✗", AMB, format!("{} (classical)", s("kx"))) };
            line(&format!("  {B}Database{R}    {col}{mark}{R} {}{}{col}{what}{R}", pad(&format!("{}:{}", s("host"), n("port")), 32), pad(&s("db"), 12)));
        }
        "endpoint" => {
            let mut shown = SHOWN.lock().unwrap();
            let (mark, col) = if !s("error").is_empty() { ("–", GRY) } else if v.get("pq").and_then(|x| x.as_bool()) == Some(true) { ("✓", GRN) } else { ("✗", RED) };
            if *shown < 25 || mark != "✓" {
                let kx = if s("error").is_empty() { s("kx") } else { "no answer".into() };
                let prov = v.get("provider").and_then(|x| x.as_str()).unwrap_or("own server");
                line(&format!("    {col}{mark}{R} {}{col}{}{R}{DIM}{prov}{R}", pad(&s("host"), 34), pad(&kx, 20)));
                *shown += 1;
            }
        }
        "repo" if s("status") == "done" => {
            let f = n("findings");
            let what = if f == 0 { format!("{GRN}clean{R}") } else { format!("{AMB}{f} finding{}{R}", if f == 1 { "" } else { "s" }) };
            let t = s("target");
            let short = if t.starts_with('/') { t.trim_end_matches('/').rsplitn(3, '/').take(2).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("/") } else { t };
            line(&format!("  {B}Repo{R}        {}{} files · {} crypto assets · {what}", pad(&short, 34), n("files"), n("assets")));
        }
        "image" if s("status") == "done" => {
            let t = s("target");
            if !s("error").is_empty() {
                line(&format!("  {B}Image{R}       {}{AMB}! not read: {}{R}", pad(&t, 34), s("error")));
            } else {
                let verdict = match v.get("capable").and_then(|x| x.as_bool()) {
                    Some(true) => format!("{GRN}✓ post-quantum capable{R}"),
                    Some(false) => format!("{RED}✗ cannot do post-quantum{R}"),
                    None => format!("{GRY}check the runtime{R}"),
                };
                let os = s("os").replace("GNU/Linux ", "");
                let lib = if s("lib").is_empty() { "no system TLS library".to_string() } else { s("lib") };
                line(&format!("  {B}Image{R}       {}{verdict}  {DIM}{os} · {lib}{R}", pad(&t, 34)));
                if s("theia") != "ok" && !s("theia").is_empty() { line(&format!("              {AMB}cbomkit-theia: {}{R}", s("theia"))); }
            }
        }
        "stage" if s("id") == "rank" && s("status") == "start" => status("Merging findings and ranking locks".into()),
        _ => {}
    }
}

#[cfg(test)]
#[path = "tests/term.rs"]
mod suite;
