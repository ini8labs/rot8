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

/// The colours, or none: colour only goes to a terminal (and never with NO_COLOR set), so output
/// saved to a file or a CI log has no escape codes.
#[derive(Clone, Copy)]
struct Pal {
    reset: &'static str,
    bold: &'static str,
    dim: &'static str,
    red: &'static str,
    amber: &'static str,
    green: &'static str,
    sky: &'static str,
    grey: &'static str,
}

const COLOR: Pal = Pal { reset: R, bold: B, dim: DIM, red: RED, amber: AMB, green: GRN, sky: SKY, grey: GRY };
const PLAIN: Pal = Pal { reset: "", bold: "", dim: "", red: "", amber: "", green: "", sky: "", grey: "" };

fn pal() -> &'static Pal { if live() { &COLOR } else { &PLAIN } }

/// "1 lock", "2 locks", "0 locks".
fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn header(mode: &str) { println!("{}", header_text(mode, pal())); }

fn header_text(mode: &str, p: &Pal) -> String {
    let Pal { reset, bold, dim, .. } = *p;
    format!("\n  {bold}ROT8 0.1{reset}  {dim}post-quantum readiness {}{reset}{dim}                          by INI8 Labs{reset}\n", if mode == "check" { "check" } else { "scan" })
}

pub fn engine(e: &EngineRun) {
    if live() {
        if let Some(w) = engine_warning(e, &COLOR) { line(&w); }
        return;
    }
    println!("{}", engine_line(e, pal()));
}

/// On a live terminal only problems are worth a line (the progress events already showed the rest).
fn engine_warning(e: &EngineRun, p: &Pal) -> Option<String> {
    (e.status != "ok" && e.name != "cbomkit-theia").then(|| format!("  {}! {} · {}: {}{}", p.amber, e.name, e.target, e.status, p.reset))
}

fn engine_line(e: &EngineRun, p: &Pal) -> String {
    let Pal { reset, bold, dim, amber, green, .. } = *p;
    let ok = if e.status == "ok" { format!("{green}✓{reset}") } else { format!("{amber}!{reset}") };
    let (one, many) = if e.what == "Outside" { ("endpoint", "endpoints") } else if e.what == "Databases" { ("target", "targets") }
        else if e.name == "cbomkit-theia" { ("asset", "assets") } else if e.name.starts_with("rot8 image") { ("TLS package", "TLS packages") } else { ("file", "files") };
    format!("  {ok} {bold}{:<9}{reset} {:<30} {:<18} {dim}{}{reset}", e.what, e.name, plural(e.items as u64, one, many),
            if e.status == "ok" { format!("{:.1}s", e.secs) } else { e.status.clone() })
}

pub fn summary(r: &Report, out: &str) {
    stop_spinner();
    print!("{}", summary_text(r, out, pal()));
}

/// Width of a count's bar: proportional to the largest count, 40 cells at most, and at least one
/// cell for anything above zero.
fn bar_len(n: usize, max: usize) -> usize {
    let max = max.max(1);
    (n.min(max) as u128 * 40).div_ceil(max as u128) as usize
}

fn summary_text(r: &Report, out: &str, p: &Pal) -> String {
    let Pal { reset, bold, dim, red, amber, green, sky, grey } = *p;
    let c = &r.counts;
    let mut s = format!("\n  {bold}{}{reset}  {sky}→{reset}  {bold}{}{reset} {dim}after merging duplicates{reset}    readiness {bold}{}{reset}/100\n\n",
                        plural(r.findings as u64, "finding", "findings"), plural(r.locks.len() as u64, "lock", "locks"), r.score);
    let max = [c.now, c.next, c.later, c.vendor, c.safe].into_iter().max().unwrap_or(1).max(1);
    let bar = |n: usize| "█".repeat(bar_len(n, max));
    s += &format!("  {red}Rotate now  {:>5}  {}{reset}\n", c.now, bar(c.now));
    s += &format!("  {amber}Next        {:>5}  {}{reset}\n", c.next, bar(c.next));
    s += &format!("  {grey}Later       {:>5}  {}{reset}\n", c.later, bar(c.later));
    if c.vendor > 0 { s += &format!("  {grey}Vendor      {:>5}  {}{reset}\n", c.vendor, bar(c.vendor)); }
    s += &format!("  {green}Safe        {:>5}  {}{reset}\n", c.safe, bar(c.safe));
    let top: Vec<&Lock> = r.locks.iter().filter(|l| l.priority != Prio::Safe).take(5).collect();
    if !top.is_empty() {
        s += "\n";
        for (i, l) in top.iter().enumerate() {
            let col = match l.priority { Prio::Now => red, Prio::Next => amber, _ => grey };
            s += &format!("  {dim}{}{reset}  {col}{:<10}{reset} {bold}{:<34}{reset} {:<26} {sky}{}{reset}\n", if i == 0 { "Top" } else { "   " }, l.priority.label(),
                          trunc(&l.title, 34), trunc(&l.algorithm, 26), l.fix.to_lowercase());
        }
    }
    s += &format!("\n  {dim}Report{reset}  {out}/rot8-report.html\n  {dim}CBOM  {reset}  {out}/rot8-cbom.json  {dim}CycloneDX 1.6{reset}\n  {dim}JSON  {reset}  {out}/rot8-report.json\n");
    for n in &r.notes { s += &format!("  {dim}{n}{reset}\n"); }
    s += "\n";
    s
}

/// At most `n` characters: longer text keeps its first n-1 and ends with "…".
fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else if n == 0 { String::new() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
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
    let out = event_out(v, &COLOR, &mut SHOWN.lock().unwrap());
    match out {
        Some(Shown::Status(s)) => status(s),
        Some(Shown::Lines(ls)) => for l in ls { line(&l) },
        None => {}
    }
}

/// What a progress event does on a live terminal.
#[derive(Debug, PartialEq)]
enum Shown {
    /// Replaces the spinner text.
    Status(String),
    /// Printed once, above the spinner.
    Lines(Vec<String>),
}

/// The terminal side of a progress event (the same events the live dashboard page reads).
/// `shown` counts endpoint lines: after 25, only endpoints that are not post-quantum are listed.
fn event_out(v: &serde_json::Value, p: &Pal, shown: &mut usize) -> Option<Shown> {
    let Pal { reset, bold, dim, red, amber, green, grey, .. } = *p;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let b = |k: &str| v.get(k).and_then(|x| x.as_bool());
    let one = |l: String| Some(Shown::Lines(vec![l]));
    match s("t").as_str() {
        "now" => Some(Shown::Status(if s("sub").is_empty() { s("text") } else { format!("{} · {}", s("text"), s("sub")) })),
        "hosts" => one(format!("  {bold}Outside{reset}     {} from {}", plural(n("count"), "public host", "public hosts"), plural(n("candidates"), "candidate name", "candidate names"))),
        "endpoint" if !s("db").is_empty() => {
            let (mark, col, what) = if !s("error").is_empty() { ("–", grey, "no answer".to_string()) }
                else if b("plaintext") == Some(true) { ("✗", red, "no TLS: accepts plaintext".to_string()) }
                else if b("pq") == Some(true) { ("✓", green, s("kx")) } else { ("✗", amber, format!("{} (classical)", s("kx"))) };
            one(format!("  {bold}Database{reset}    {col}{mark}{reset} {}{}{col}{what}{reset}", pad(&format!("{}:{}", s("host"), n("port")), 32), pad(&s("db"), 12)))
        }
        "endpoint" => {
            let (mark, col) = if !s("error").is_empty() { ("–", grey) } else if b("pq") == Some(true) { ("✓", green) } else { ("✗", red) };
            if *shown >= 25 && mark == "✓" { return None; }
            *shown += 1;
            let kx = if s("error").is_empty() { s("kx") } else { "no answer".into() };
            let prov = v.get("provider").and_then(|x| x.as_str()).unwrap_or("own server");
            one(format!("    {col}{mark}{reset} {}{col}{}{reset}{dim}{prov}{reset}", pad(&s("host"), 34), pad(&kx, 20)))
        }
        "repo" if s("status") == "done" => {
            let f = n("findings");
            let what = if f == 0 { format!("{green}clean{reset}") } else { format!("{amber}{}{reset}", plural(f, "finding", "findings")) };
            one(format!("  {bold}Repo{reset}        {}{} · {} · {what}", pad(&short_path(&s("target")), 34), plural(n("files"), "file", "files"), plural(n("assets"), "crypto asset", "crypto assets")))
        }
        "image" if s("status") == "done" => {
            let t = s("target");
            if !s("error").is_empty() {
                return one(format!("  {bold}Image{reset}       {}{amber}! not read: {}{reset}", pad(&t, 34), s("error")));
            }
            let verdict = match b("capable") {
                Some(true) => format!("{green}✓ post-quantum capable{reset}"),
                Some(false) => format!("{red}✗ cannot do post-quantum{reset}"),
                None => format!("{grey}check the runtime{reset}"),
            };
            let os = s("os").replace("GNU/Linux ", "");
            let lib = if s("lib").is_empty() { "no system TLS library".to_string() } else { s("lib") };
            let mut ls = vec![format!("  {bold}Image{reset}       {}{verdict}  {dim}{os} · {lib}{reset}", pad(&t, 34))];
            if s("theia") != "ok" && !s("theia").is_empty() { ls.push(format!("              {amber}cbomkit-theia: {}{reset}", s("theia"))); }
            Some(Shown::Lines(ls))
        }
        "stage" if s("id") == "rank" && s("status") == "start" => Some(Shown::Status("Merging findings and ranking locks".into())),
        _ => None,
    }
}

/// A repository path as its last two parts ("/home/me/code/app/" → "code/app"); anything else as is.
fn short_path(t: &str) -> String {
    if t.starts_with('/') { t.trim_end_matches('/').rsplitn(3, '/').take(2).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("/") } else { t.to_string() }
}

#[cfg(test)]
#[path = "tests/term.rs"]
mod suite;
