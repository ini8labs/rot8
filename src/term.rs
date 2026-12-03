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
    let ok = if e.status == "ok" { format!("{GRN}✓{R}") } else { format!("{AMB}–{R}") };
    println!("  {ok} {B}{:<9}{R} {:<30} {:<18} {DIM}{}{R}", e.what, e.name, format!("{} {}", e.items, if e.what == "Outside" { "endpoints" } else if e.name == "cbomkit-theia" { "assets" } else { "files" }),
             if e.status == "ok" { format!("{:.1}s", e.secs) } else { e.status.clone() });
}

pub fn summary(r: &Report, out: &str) {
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
    println!("\n  {DIM}Dashboard upload is off in this build. Nothing left this machine{}.{R}\n", if r.endpoints.is_empty() { "" } else { " except the TLS handshakes" });
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}
