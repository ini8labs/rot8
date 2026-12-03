//! Outputs: the HTML report (same look as the Rot8 designs), JSON, and a CycloneDX 1.6 CBOM.
use crate::model::*;
use std::fmt::Write;

pub const LOGO: &str = include_str!("../assets/logo/rot8-wordmark.svg");
const MARK: &str = include_str!("../assets/logo/rot8-mark.svg");

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn logo(h: u32) -> String {
    LOGO.replacen("<svg ", &format!("<svg height=\"{h}\" role=\"img\" aria-label=\"Rot8\" style=\"display:block\" "), 1)
}

pub fn pill(p: Prio, text: Option<&str>) -> String {
    let (cls, icon) = match p {
        Prio::Now => ("now", "rotate-cw"), Prio::Next => ("next", "clock"), Prio::Later => ("later", "hourglass"), Prio::Vendor => ("later", "building-2"), Prio::Safe => ("safe", "shield-check"),
    };
    format!("<span class=\"pill {cls}\">{}{}</span>", crate::ui::icon(icon, 13, "currentColor"), esc(text.unwrap_or(p.label())))
}

pub fn fix_tag(f: &str) -> String {
    if f == "—" { return "<span class=\"muted\">—</span>".into(); }
    let cls = if f == "Quick win" { "fix quick" } else { "fix" };
    let icon = match f { "Quick win" => "zap", "Project" => "route", "Upgrade" => "arrow-up-right", "Retire" => "x", "Code change" => "code",
                         "Planned" => "calendar", "Ask vendor" => "mail", "Config change" => "file-code-2", _ => "" };
    format!("<span class=\"{cls}\">{}{}</span>", crate::ui::icon(icon, 13, "currentColor"), esc(f))
}

pub fn ring(v: u32) -> String {
    let (size, sw) = (140.0f32, 12.0f32);
    let r = (size - sw) / 2.0;
    let c = 2.0 * std::f32::consts::PI * r;
    let col = if v >= 80 { "#079455" } else if v >= 50 { "#f79009" } else { "#dc6803" };
    format!(r##"<div class="ring"><svg viewBox="0 0 {size} {size}" width="{size}" height="{size}" aria-hidden="true" style="transform:rotate(-90deg)">
<circle cx="{h}" cy="{h}" r="{r}" fill="none" stroke="#f0f2f7" stroke-width="{sw}"/>
<circle cx="{h}" cy="{h}" r="{r}" fill="none" stroke="{col}" stroke-width="{sw}" stroke-linecap="round" stroke-dasharray="{d:.1} {c:.1}"/></svg>
<div class="ringv"><b>{v}</b><span>/ 100</span></div></div>"##, h = size / 2.0, d = c * v as f32 / 100.0)
}

pub const CSS: &str = r#"
:root{--ink:#0a1033;--text:#1d2440;--body:#475069;--muted:#606781;--line:#e6e8f0;--line2:#f0f2f7;--ground:#f7f8fb;--blue:#2563eb;--night:#070b24}
*{box-sizing:border-box}body{font-variant-ligatures:no-contextual;font-feature-settings:'calt' 0;margin:0;background:var(--ground);font-family:Inter,system-ui,-apple-system,sans-serif;color:var(--text)}
a{color:var(--blue);text-decoration:none}
.top{background:#fff;border-bottom:1px solid var(--line)}.wrap{max-width:1200px;margin:0 auto;padding:0 24px}
.bar{height:68px;display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
.btn{display:inline-flex;align-items:center;gap:8px;height:36px;padding:0 14px;border-radius:10px;font-size:13.5px;font-weight:600;border:1px solid var(--line);background:#fff;color:var(--text)}
.btn.dark{background:var(--ink);border-color:var(--ink);color:#fff}
h1{margin:10px 0 0;font-family:'Inter Tight',Inter,sans-serif;font-size:40px;line-height:1.1;font-weight:600;letter-spacing:-.025em;color:var(--ink)}
.kicker{font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.meta{margin-top:10px;font-size:14px;color:var(--body);display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.card{background:#fff;border:1px solid var(--line);border-radius:20px;margin-top:28px}
.sum{display:flex;align-items:center;gap:40px;flex-wrap:wrap;padding:32px}
.ring{position:relative;width:140px;height:140px;flex:none}.ringv{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.ringv b{font-family:'Inter Tight',Inter,sans-serif;font-size:44px;font-weight:600;letter-spacing:-.03em;color:var(--ink);line-height:1}.ringv span{font-size:12px;color:var(--muted);margin-top:4px}
.verdict{font-family:'Inter Tight',Inter,sans-serif;font-size:26px;font-weight:600;letter-spacing:-.02em;color:var(--ink)}
.lead{margin:8px 0 0;font-size:16px;line-height:1.55;color:var(--body);max-width:560px}
.stats{display:flex;gap:36px;flex-wrap:wrap}.stat b{display:block;font-family:'Inter Tight',Inter,sans-serif;font-size:32px;font-weight:600;letter-spacing:-.03em;color:var(--ink);line-height:1;font-variant-numeric:tabular-nums}
.stat span{display:block;font-size:13px;color:var(--body);margin-top:8px}.stat.now b{color:#b42318}.stat.safe b{color:#067647}
.head{padding:22px 24px 14px}.head h2{margin:0;font-family:'Inter Tight',Inter,sans-serif;font-size:20px;font-weight:600;color:var(--ink)}.head p{margin:4px 0 0;font-size:13.5px;color:var(--body)}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:900px}
th{text-align:left;font-size:12px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;color:var(--muted);padding:12px 16px;border-bottom:1px solid var(--line);background:var(--ground);white-space:nowrap}
td{padding:14px 16px;border-bottom:1px solid var(--line2);vertical-align:top;font-size:13.5px;color:var(--body)}
td.name b{display:block;font-size:14px;color:var(--ink)}td.name span{display:block;font-size:12.5px;color:var(--muted);margin-top:3px}
.mono{font-family:'JetBrains Mono',ui-monospace,Menlo,monospace;font-size:12.5px;color:var(--text)}.mono.ok{color:#067647}
.pill{display:inline-flex;align-items:center;gap:5px;padding:3px 9px 3px 7px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.pill.now{background:#fef3f2;color:#b42318}.pill.next{background:#fffaeb;color:#b54708}.pill.later{background:#f2f4f7;color:#475069}.pill.safe{background:#ecfdf3;color:#067647}
.fix{display:inline-flex;align-items:center;gap:5px;padding:3px 9px 3px 7px;border-radius:999px;font-size:12px;font-weight:600;background:#f2f4f7;color:#475069;white-space:nowrap}
.tgt{display:flex;gap:12px;align-items:flex-start}.lg{display:flex;gap:6px;align-items:center;flex:none;padding-top:1px}.lgbox{width:34px;height:34px;border-radius:9px;border:1px solid var(--line);background:#fff;display:flex;align-items:center;justify-content:center;flex:none}
.places div{display:flex;align-items:center;gap:6px}.fix.quick{background:#eef4ff;color:#1d4ed8}
.muted{color:var(--muted)}.places div{white-space:nowrap}.places .k{font-weight:600;color:var(--text)}
details summary{cursor:pointer;color:var(--blue);font-weight:600;font-size:13px;list-style:none;margin-top:6px}
.hit{display:flex;gap:10px;margin-top:8px;font-size:13px;line-height:1.45}.hit .r{font-family:'JetBrains Mono',monospace;font-size:12px;font-weight:600;color:#1d4ed8;flex:none;width:34px}
.note{display:flex;gap:12px;padding:16px 24px;background:var(--ground);border-top:1px solid var(--line);font-size:13.5px;line-height:1.55;color:var(--body);border-radius:0 0 20px 20px}
.engines{display:flex;gap:24px;flex-wrap:wrap;padding:18px 24px;font-size:13px;color:var(--body)}.engines b{color:var(--ink)}
.cta{margin-top:28px;border-radius:22px;background:var(--night);padding:36px 40px;color:#b9c3e0;display:flex;gap:32px;flex-wrap:wrap;align-items:center;justify-content:space-between}
.cta h3{margin:0;font-family:'Inter Tight',Inter,sans-serif;font-size:26px;font-weight:600;color:#fff;letter-spacing:-.02em}.cta p{margin:10px 0 0;font-size:15px;line-height:1.55;max-width:520px}
.cmd{font-family:'JetBrains Mono',monospace;font-size:13.5px;color:#e6ebfa;background:#0b1230;border:1px solid rgba(255,255,255,.1);border-radius:12px;padding:16px 18px;white-space:nowrap;overflow-x:auto}
.foot{padding:28px 0 56px;font-size:13px;color:var(--muted);display:flex;gap:12px;align-items:center}
"#;

/// One row per target (domain, repository, image): what ran on it, what it concluded, and its locks.
pub fn scanned_table(r: &Report) -> String { scanned_table_with(r, false) }

/// `logos`: official marks served by the dashboard (/assets/brands); off for the standalone report file.
pub fn scanned_table_with(r: &Report, logos: bool) -> String {
    let mut order: Vec<String> = vec![];
    for e in &r.engines { if !order.contains(&e.target) { order.push(e.target.clone()); } }
    let mut rows = String::new();
    for t in order {
        let runs: Vec<&EngineRun> = r.engines.iter().filter(|e| e.target == t).collect();
        let kind = runs.first().map(|e| e.what.as_str()).unwrap_or("");
        let base = t.trim_end_matches('/').rsplit('/').next().unwrap_or(&t).to_string();
        let locks = r.locks.iter().filter(|l| l.priority != Prio::Safe && l.places.iter().any(|p| match kind {
            "Outside" => p.kind == "Outside",
            "Databases" => p.kind == "Database",
            "Image" => p.path.starts_with(&format!("{t} ·")),
            _ => p.path.starts_with(&format!("{base}/")) || p.path.starts_with(&format!("{base}:")),
        })).count();
        let what = runs.iter().map(|e| {
            let (one, many) = if e.what == "Outside" { ("endpoint", "endpoints") } else if e.what == "Databases" { ("target", "targets") }
                else if e.name == "cbomkit-theia" { ("crypto asset", "crypto assets") } else if e.name.starts_with("rot8 image") { ("TLS package", "TLS packages") } else { ("file", "files") };
            let unit = if e.items == 1 { one } else { many };
            let state = if e.status == "ok" { String::new() } else { format!("<div style=\"color:#b42318;font-size:12.5px;line-height:1.4;margin-top:3px\">{}{}</div>", "Not read: ", esc(e.status.trim_start_matches("found nothing: ").trim_start_matches("failed: "))) };
            format!("<div style=\"margin-bottom:4px\"><b style=\"color:var(--ink)\">{}</b> · {} {unit}{}{state}</div>", esc(&e.name), e.items,
                if e.left_out > 0 { format!(" · {} public root CAs left out", e.left_out) } else { String::new() })
        }).collect::<String>();
        let detail = runs.iter().filter(|e| !e.detail.is_empty()).map(|e| format!("<div>{}</div>", esc(&e.detail))).collect::<String>();
        let label = match kind { "Outside" => "Domain", "Image" => "Image", "Databases" => "Databases", _ => "Repository" };
        let remote = runs.iter().find(|e| e.detail.starts_with("Hosted at ")).map(|e| e.detail.clone()).unwrap_or_default();
        let os = runs.iter().find(|e| e.name.starts_with("rot8 image")).map(|e| e.detail.clone()).unwrap_or_default();
        let mark = match (kind, logos) {
            ("Outside", _) => format!("<span class=\"lgbox\">{}</span>", crate::ui::icon("globe", 18, "#2563eb")),
            ("Databases", _) => format!("<span class=\"lgbox\">{}</span>", crate::ui::icon("database", 18, "#4169E1")),
            ("Image", true) => { let (l, a) = crate::ui::image_logo(&t); format!("<span class=\"lgbox\">{}</span>{}", crate::ui::brand(l, 20, a),
                crate::ui::os_logo(&os).map(|(o, oa)| format!("<span class=\"lgbox\" title=\"{oa}\">{}</span>", crate::ui::brand(o, 18, oa))).unwrap_or_default()) }
            ("Image", false) => format!("<span class=\"lgbox\">{}</span>", crate::ui::icon("container", 18, "#2496ED")),
            (_, true) => { let (l, a) = crate::ui::repo_logo(&remote); format!("<span class=\"lgbox\">{}</span>", crate::ui::brand(l, 18, a)) }
            _ => format!("<span class=\"lgbox\">{}</span>", crate::ui::icon("folder-git-2", 18, "#475069")),
        };
        let lockcell = if locks == 0 { "<span class=\"muted\">none</span>".to_string() } else { format!("<b style=\"color:var(--ink)\">{locks}</b>") };
        write!(rows, "<tr><td><div class=\"tgt\"><div class=\"lg\">{mark}</div><div style=\"min-width:0\"><b class=\"mono\" style=\"display:block;font-size:13px;color:var(--ink);overflow-wrap:anywhere\">{}</b><span style=\"display:block;font-size:12.5px;color:var(--muted);margin-top:3px\">{label}</span></div></div></td><td style=\"font-size:13px\">{what}</td><td style=\"font-size:13px\">{detail}</td><td>{lockcell}</td></tr>", esc(&t)).ok();
    }
    format!(r#"<section class="card"><div class="head"><h2>What was scanned</h2><p>Every domain, repository and image, what ran on it and what it found. Locks counts exclude safe ones.</p></div>
<div class="scroll"><table style="table-layout:fixed"><colgroup><col style="width:26%"><col style="width:31%"><col style="width:35%"><col style="width:8%"></colgroup><thead><tr><th>Target</th><th>Engines</th><th>Finding</th><th>Locks</th></tr></thead><tbody>{rows}</tbody></table></div></section>"#)
}

pub fn html(r: &Report, web: bool) -> String {
    let mut s = String::new();
    let c = &r.counts;
    let total = r.locks.len();
    let not_ready = r.endpoints.iter().filter(|e| e.error.is_none() && !e.pq).count();
    let vendor_only = r.endpoints.iter().filter(|e| e.error.is_none() && !e.pq && e.managed).count();
    let reachable = r.endpoints.iter().filter(|e| e.error.is_none()).count();
    let verdict = if r.locks.is_empty() { "Nothing found" } else if r.score >= 80 { "Ready" } else if r.score >= 50 { "On the way" } else { "Not ready yet" };
    let lead = if r.mode == "check" {
        if reachable == 0 { "No public endpoint answered on port 443.".to_string() }
        else if not_ready == 0 { format!("All {reachable} public endpoints already offer hybrid post-quantum key exchange.") }
        else { format!("{not_ready} of {reachable} public endpoints use key exchange that a quantum computer could break later{}. Traffic recorded today could be read then.",
                       if vendor_only > 0 { format!(" ({vendor_only} of them run by a platform you would ask)") } else { String::new() }) }
    } else if r.locks.is_empty() {
        "No RSA or elliptic-curve locks were found in what was scanned.".to_string()
    } else {
        let quick = r.locks.iter().filter(|l| l.priority == Prio::Now && (l.fix == "Quick win" || l.fix == "Config change")).count();
        format!("{} locks need rotating now{}. {} findings merged into {} locks.", c.now, if quick > 0 { format!(", {quick} of them config changes") } else { String::new() }, r.findings, total)
    };
    let nav = if web {
        r#"<div style="display:flex;gap:10px;flex-wrap:wrap"><a class="btn" href="/">Check another domain</a><a class="btn dark" href="/#review">Book a readiness review</a></div>"#.to_string()
    } else {
        "<span class=\"muted\" style=\"font-size:13px\">Rot8 0.1 · by INI8 Labs</span>".to_string()
    };
    write!(s, r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Rot8 · {t}</title><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Inter+Tight:wght@600&family=JetBrains+Mono:wght@400;500;600&display=swap">
<style>{CSS}</style></head><body>
<header class="top"><div class="wrap bar"><a href="{home}" aria-label="Rot8">{logo}</a>{nav}</div></header>
<main class="wrap" style="padding-top:40px">
<div class="kicker">{kicker}</div><h1>{t}</h1>
<div class="meta">Checked {when} · {scope}</div>
<section class="card sum">{ring}<div style="flex:1 1 360px;min-width:0"><div class="verdict">{verdict}</div><p class="lead">{lead}</p></div>
<div class="stats"><div class="stat"><b>{total}</b><span>{unit}</span></div><div class="stat now"><b>{now}</b><span>rotate now</span></div><div class="stat"><b>{next}</b><span>next</span></div><div class="stat"><b>{later}</b><span>later</span></div>{vendor}<div class="stat safe"><b>{safe}</b><span>already safe</span></div></div></section>
"#, t = esc(&r.target), home = if web { "/" } else { "#" }, logo = logo(24), when = esc(&r.when),
        kicker = if r.mode == "check" { "Readiness check · outside view" } else { "Readiness scan" },
        scope = if r.mode == "check" { "public endpoints only" } else { "outside view and repositories" },
        ring = ring(r.score), unit = if r.mode == "check" { "endpoints" } else { "locks" },
        total = if r.mode == "check" { reachable } else { total },
        vendor = if c.vendor > 0 { format!("<div class=\"stat\"><b>{}</b><span>vendor</span></div>", c.vendor) } else { String::new() },
        now = c.now, next = c.next, later = c.later, safe = c.safe).ok();

    if !r.endpoints.is_empty() {
        let mut rows = String::new();
        let mut eps: Vec<&Endpoint> = r.endpoints.iter().filter(|e| e.error.is_none() || e.protocol == "Legacy TLS").collect();
        let lock_for = |e: &Endpoint| r.locks.iter().find(|l| l.id == format!("ep:{}:{}", e.host, e.port));
        eps.sort_by_key(|e| (lock_for(e).map(|l| (l.priority, l.rank)).unwrap_or((Prio::Safe, 0)), e.host.matches('.').count(), e.host.clone()));
        // identical answers (same provider, protocol, key exchange, certificate) collapse into one row when there are 3 or more
        let sig = |e: &Endpoint| format!("{:?}|{}|{}|{}|{}|{}", lock_for(e).map(|l| l.priority), e.provider.clone().unwrap_or_default(), e.protocol, e.kx,
                                       e.cert.as_ref().map(|c| c.key.clone()).unwrap_or_default(), e.cert.as_ref().map(|c| c.issuer.clone()).unwrap_or_default());
        let mut groups: Vec<(String, Vec<&Endpoint>)> = vec![];
        for e in eps {
            let k = sig(e);
            match groups.iter_mut().find(|(g, _)| *g == k) { Some((_, v)) => v.push(e), None => groups.push((k, vec![e])) }
        }
        let cert_cell = |e: &Endpoint| e.cert.as_ref().map(|c| if e.protocol == "SSH" { esc(&c.key) } else {
            format!("<span class=\"mono\">{}</span><br><span class=\"muted\" style=\"font-size:12px\">{} · to {}</span>", esc(&c.key), esc(&c.issuer), esc(&c.not_after)) }).unwrap_or_default();
        let prov_cell = |e: &Endpoint| match &e.provider { Some(p) => format!("{}{}", esc(p), if e.managed { "<br><span class=\"muted\" style=\"font-size:12px\">platform-run</span>" } else { "" }),
                                                          None => "<span class=\"muted\">own server</span>".into() };
        for (_, g) in &groups {
            let e = g[0];
            let l = lock_for(e);
            let tail = format!("<td>{}</td><td><span class=\"mono{}\">{}</span></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>",
                esc(&e.protocol), if e.pq { " ok" } else { "" }, esc(&e.kx), cert_cell(e), prov_cell(e),
                l.map(|l| esc(&l.action)).unwrap_or_default(), l.map(|l| pill(l.priority, None)).unwrap_or_default());
            if g.len() >= 3 {
                let names = g.iter().map(|x| esc(&x.host)).collect::<Vec<_>>().join(", ");
                write!(rows, "<tr><td class=\"name\"><b>{} hosts, same setup</b><span>{}</span><details><summary>Show all</summary><div style=\"font-size:12.5px;line-height:1.6;margin-top:6px\">{}</div></details></td>{}</tr>",
                    g.len(), esc(&g.iter().take(3).map(|x| x.host.clone()).collect::<Vec<_>>().join(", ")), names, tail).ok();
            } else {
                for e in g {
                    let found = e.found_by.iter().filter(|f| *f != "domain").cloned().collect::<Vec<_>>().join(", ");
                    write!(rows, "<tr><td class=\"name\"><b>{}</b><span>:{} · {} ms{}</span></td>{}</tr>", esc(&e.host), e.port, e.ms,
                        if found.is_empty() { String::new() } else { format!(" · found by {}", esc(&found)) }, tail).ok();
                }
            }
        }
        let down: Vec<String> = r.endpoints.iter().filter(|e| e.error.is_some() && e.protocol != "Legacy TLS").map(|e| format!("{}:{} ({})", e.host, e.port, e.error.as_deref().unwrap_or(""))).collect();
        write!(s, r#"<section class="card"><div class="head"><h2>Public endpoints</h2><p>Key exchange is what we check first: recorded traffic can be decrypted later.</p></div>
<div class="scroll"><table><thead><tr><th>Endpoint</th><th>Protocol</th><th>Key exchange</th><th>Certificate</th><th>Served by</th><th>What to do</th><th>Priority</th></tr></thead><tbody>{rows}</tbody></table></div>
<div class="note"><span aria-hidden="true">ⓘ</span><div>Certificates (RSA, ECDSA) are not flagged yet: post-quantum certificates are not widely supported. {down}</div></div></section>"#,
            down = if down.is_empty() { String::new() } else { format!("<br>Not reachable: {}", esc(&down.join(", "))) }).ok();
    }

    let file_locks: Vec<&Lock> = r.locks.iter().filter(|l| !(r.mode == "check" && l.id.starts_with("ep:"))).collect();
    if !file_locks.is_empty() {
        let mut rows = String::new();
        for l in file_locks.iter().take(400) {
            let places = l.places.iter().map(|p| format!("<div title=\"{}\">{}<span class=\"mono\">{}</span></div>", esc(&p.kind), crate::ui::icon(crate::ui::place_icon(&p.kind), 14, "#606781"), esc(&p.path))).collect::<String>();
            let hits = l.hits.iter().map(|h| format!("<div class=\"hit\"><span class=\"r\">{}</span><div><b style=\"color:var(--ink)\">{}</b><br>{} <span class=\"muted\">→ {}</span></div></div>", esc(&h.rule), esc(&h.title), esc(&h.detail), esc(&h.effect))).collect::<String>();
            let rank = if l.rank > 0 { Some(format!("Rotate now · #{}", l.rank)) } else { None };
            write!(rows, "<tr><td>{}</td><td class=\"name\"><b>{}</b><span>{}</span><details><summary>Why · {}</summary>{}{}</details></td><td><span class=\"mono\">{}</span></td><td class=\"places\">{}</td><td>{}<div style=\"margin-top:6px;font-size:12.5px\">{}</div></td></tr>",
                pill(l.priority, rank.as_deref()), esc(&l.title), esc(&l.what), if l.hits.len() == 1 { "1 rule".to_string() } else { format!("{} rules", l.hits.len()) }, hits,
                l.extra.as_ref().map(|e| format!("<div class=\"mono muted\" style=\"margin-top:8px;font-size:11.5px;white-space:pre-wrap\">{}</div>", esc(e))).unwrap_or_default(),
                esc(&l.algorithm), places, fix_tag(&l.fix), esc(&l.action)).ok();
        }
        write!(s, r#"<section class="card"><div class="head"><h2>Locks</h2><p>Ranked by the decision model: exposure first, then the size of the fix. Open "Why" to see the rules that fired.</p></div>
<div class="scroll"><table><thead><tr><th>Priority</th><th>Lock</th><th>Algorithm</th><th>Found in</th><th>Fix</th></tr></thead><tbody>{rows}</tbody></table></div></section>"#).ok();
    }

    s.push_str(&scanned_table(r));
    let notes = r.notes.iter().filter(|n| !n.contains("left out of")).map(|n| format!("<div>{}</div>", esc(n))).collect::<String>();
    write!(s, r#"<section class="card"><div class="head"><h2>Assumptions</h2></div><div class="note" style="border-top:0;border-radius:0 0 20px 20px"><span aria-hidden="true">ⓘ</span><div>{notes}</div></div></section>"#).ok();
    if web && r.mode == "check" {
        write!(s, r#"<section class="cta"><div><h3>This is the outside view. Most locks are inside.</h3><p>Run the open-source scanner on your network. It checks code, configs and internal endpoints, and sends nothing unless you say yes.</p></div>
<div class="cmd">$ rot8 scan --domain {d} --repos ./code</div></section>"#, d = esc(&r.target)).ok();
    }
    write!(s, r#"<div class="foot">{mark}Rot8 0.1 · an open-source project by INI8 Labs</div></main></body></html>"#, mark = foot_mark()).ok();
    s
}

/// The small mark in the report footer. Its gradient gets its own id: the wordmark in the header
/// already uses id "a", and a second element with that id would make the mark paint with the
/// wordmark's gradient (and the page would have duplicate ids).
fn foot_mark() -> String {
    MARK.replacen("<svg ", "<svg width=\"22\" height=\"22\" aria-hidden=\"true\" ", 1)
        .replace("id=\"a\"", "id=\"rot8-foot-a\"").replace("url(#a)", "url(#rot8-foot-a)")
}

/// What kind of cryptographic asset a lock is, as CycloneDX `cryptoProperties`.
fn crypto_properties(l: &Lock) -> serde_json::Value {
    use serde_json::json;
    let tls_like = ["ep:", "cfg:", "sshcfg:", "dbconn:", "mx:", "imgtls:"];
    if tls_like.iter().any(|p| l.id.starts_with(p)) {
        // endpoints, server configs, database connections, mail and TLS libraries in images are all about the handshake
        json!({"assetType": "protocol", "protocolProperties": {"type": if l.what.contains("SSH") { "ssh" } else { "tls" }}})
    } else if l.id.starts_with("cert:") {
        json!({"assetType": "certificate", "certificateProperties": {"subjectName": l.title, "certificateFormat": "X.509"}})
    } else if l.id.starts_with("key:") {
        json!({"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key"}})
    } else {
        json!({"assetType": "algorithm", "algorithmProperties": {"primitive": if l.algorithm.contains("ECDH") { "key-agree" } else if l.what.contains("ncrypt") { "pke" } else { "signature" }}})
    }
}

/// `when` as written by `now_string` ("4 December 2026, 10:20 UTC") in RFC 3339, which CycloneDX
/// requires for `metadata.timestamp`. None for anything else.
fn rfc3339(when: &str) -> Option<String> {
    let p: Vec<&str> = when.split_whitespace().collect();
    let [day, month, year, hm, "UTC"] = p.as_slice() else { return None };
    let month = (1u8..=12).find_map(|m| time::Month::try_from(m).ok().filter(|x| x.to_string() == *month))?;
    let year: i32 = year.strip_suffix(',')?.parse().ok().filter(|y| (1000..=9999).contains(y))?;
    let date = time::Date::from_calendar_date(year, month, day.parse().ok()?).ok()?;
    let (h, m) = hm.split_once(':')?;
    let (h, m): (u8, u8) = (h.parse().ok()?, m.parse().ok()?);
    if h > 23 || m > 59 { return None; }
    Some(format!("{:04}-{:02}-{:02}T{h:02}:{m:02}:00Z", date.year(), u8::from(date.month()), date.day()))
}

/// A serial number for the CBOM: a name-based UUID (RFC 4122 layout with the version-5 and variant
/// bits set) taken from the SHA-256 of the report itself, so the same scan always gives the same
/// CBOM and different scans give different ones.
fn serial_number(r: &Report) -> String {
    use sha2::{Digest, Sha256};
    let mut b: [u8; 16] = Sha256::digest(serde_json::to_vec(r).unwrap_or_default())[..16].try_into().unwrap_or_default();
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!("urn:uuid:{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// CycloneDX 1.6 CBOM with one cryptographic-asset component per lock.
pub fn cbom(r: &Report) -> serde_json::Value {
    use serde_json::json;
    let comps: Vec<serde_json::Value> = r.locks.iter().enumerate().map(|(i, l)| {
        json!({"type": "cryptographic-asset", "bom-ref": format!("rot8-{i}"), "name": format!("{} · {}", l.title, l.algorithm), "cryptoProperties": crypto_properties(l),
               "evidence": {"occurrences": l.places.iter().map(|p| json!({"location": p.path})).collect::<Vec<_>>()},
               "properties": [{"name": "rot8:priority", "value": l.priority.label()}, {"name": "rot8:fix", "value": l.fix}, {"name": "rot8:action", "value": l.action},
                              {"name": "rot8:rules", "value": l.hits.iter().map(|h| h.rule.clone()).collect::<Vec<_>>().join(",")}]})
    }).collect();
    let mut metadata = json!({"tools": {"components": [{"type": "application", "name": "rot8", "version": "0.1.0", "publisher": "INI8 Labs"}]},
                              "component": {"type": "application", "name": r.target}});
    if let Some(ts) = rfc3339(&r.when) { metadata["timestamp"] = json!(ts); }
    json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": serial_number(r), "version": 1, "metadata": metadata, "components": comps})
}

#[cfg(test)]
#[path = "tests/report.rs"]
mod suite;
