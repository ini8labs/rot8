//! Tests for `report` (a child module of it, so private items are reachable via `super::`).
#![allow(unused_imports)]
use super::*;
use proptest::prelude::*;
use serde_json::Value;
use std::collections::BTreeSet;

// ------------------------------------------------------------------ builders

fn ep(host: &str, port: u16, protocol: &str, kx: &str, pq: bool) -> Endpoint {
    let mut e = Endpoint::new(host, port, protocol);
    e.kx = kx.into();
    e.pq = pq;
    e.ms = 42;
    e
}

fn cert(key: &str, issuer: &str, not_after: &str) -> CertInfo {
    CertInfo { key: key.into(), issuer: issuer.into(), not_after: not_after.into(), ..Default::default() }
}

fn finding(key: &str, title: &str, what: &str, algorithm: &str, kind: &str, path: &str, class: Class) -> Finding {
    Finding { key: key.into(), title: title.into(), what: what.into(), algorithm: algorithm.into(),
              place: Place { kind: kind.into(), path: path.into(), how: "test".into() }, internet_facing: false, class, extra: None }
}

fn run(name: &str, what: &str, target: &str, items: usize, status: &str, detail: &str) -> EngineRun {
    EngineRun { name: name.into(), what: what.into(), target: target.into(), items, status: status.into(), secs: 1.5, detail: detail.into(), ..Default::default() }
}

const IMAGE_DETAIL: &str = "Debian GNU/Linux 12 (bookworm) · OpenSSL 3.0.15 cannot offer X25519MLKEM768";

/// Outside endpoints of every kind: classical TLS 1.3, hybrid, TLS 1.2, platform-run, unreachable, and a plaintext database.
fn sample_endpoints() -> Vec<Endpoint> {
    let mut api = ep("api.example.com", 443, "TLS 1.3", "X25519", false);
    api.cert = Some(cert("RSA 2048", "Example Issuing CA", "2027-03-01"));
    api.found_by = vec!["domain".into(), "crt.sh".into()];
    let www = ep("www.example.com", 443, "TLS 1.3", "X25519MLKEM768", true);
    let old = ep("old.example.com", 443, "TLS 1.2", "ECDHE P-256", false);
    let mut shop = ep("shop.example.com", 443, "TLS 1.3", "X25519", false);
    shop.provider = Some("Vercel".into());
    shop.managed = true;
    let mut down = ep("down.example.com", 443, "", "", false);
    down.error = Some("connection timed out".into());
    let mut db = ep("db.example.internal", 5432, "", "", false);
    db.db = "PostgreSQL".into();
    db.plaintext = true;
    vec![api, www, old, shop, down, db]
}

fn sample_findings() -> Vec<Finding> {
    let mut code = finding("code:app/src/sign.py:RSA", "sign.py", "Creates RSA keys", "RSA", "Code", "app/src/sign.py:12", Class::CodeSignature);
    code.extra = Some("key = rsa.generate_private_key(65537, 2048)".into());
    let mut img = finding("imgtls:nginx:1.25", "nginx:1.25", "TLS library in the image", "openssl 3.0.15-1~deb12u1", "Image", "nginx:1.25 · package database",
                          Class::ImageTls { capable: false, summary: "OpenSSL 3.0 cannot offer X25519MLKEM768".into() });
    img.extra = Some(IMAGE_DETAIL.into());
    vec![
        finding("cert:Example Root CA|2040", "Example Root CA", "CA certificate", "RSA 4096", "Repo", "app/certs/root.pem",
                Class::Certificate { is_ca: true, year: 2040, quantum_safe: false }),
        finding("key:app/keys/server.key", "server.key", "Private key", "RSA 2048", "Repo", "app/keys/server.key", Class::PrivateKey),
        code,
        img,
    ]
}

fn sample_engines() -> Vec<EngineRun> {
    vec![
        run("rot8 discovery + TLS probe (rustls + aws-lc-rs)", "Outside", "example.com", 5, "ok", "1 of 4 reachable endpoints offer hybrid post-quantum key exchange"),
        run("rot8 database and service TLS check", "Databases", "databases and internal services", 1, "ok", ""),
        run("rot8 file scan (keys, certs, configs, code)", "Code", "/work/app", 42, "ok", "Hosted at github.com/example/app"),
        run("cbomkit-theia", "Code", "/work/app", 0, "failed: cbomkit-theia is not installed", ""),
        run("rot8 image check (TLS library)", "Image", "nginx:1.25", 1, "ok", IMAGE_DETAIL),
    ]
}

/// A scan built the way the scanner builds it. Data must stay secret 30 years, so the ranking does
/// not depend on the current year.
fn sample() -> Report {
    crate::build_report("example.com", "scan", sample_endpoints(), sample_findings(), sample_engines(),
                        vec!["Hostnames: 12 candidate names, 5 resolved.".into(), "3 public root CAs left out of /work/app".into()], Some(30.0))
}

/// The HTML between a card's heading and the end of its section.
fn section<'a>(html: &'a str, heading: &str) -> &'a str {
    let start = html.find(&format!("<h2>{heading}</h2>")).unwrap_or_else(|| panic!("no section {heading}"));
    let end = html[start..].find("</section>").unwrap() + start;
    &html[start..end]
}

/// The body rows of the first table in `html`.
fn trs(html: &str) -> Vec<&str> {
    let body = &html[html.find("<tbody>").unwrap() + 7..html.find("</tbody>").unwrap()];
    body.split("<tr>").filter(|r| !r.is_empty()).collect()
}

fn unesc(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&")
}

/// A small XML well-formedness check: every tag closes in order, quotes in attributes respected, one root.
fn well_formed(svg: &str) -> Result<(), String> {
    let mut stack: Vec<String> = vec![];
    let mut roots = 0;
    let mut rest = svg;
    while let Some(i) = rest.find('<') {
        rest = &rest[i..];
        if rest.starts_with("<!--") { rest = &rest[rest.find("-->").ok_or("open comment")? + 3..]; continue; }
        if rest.starts_with("<?") { rest = &rest[rest.find("?>").ok_or("open declaration")? + 2..]; continue; }
        let mut q: Option<char> = None;
        let mut end = None;
        for (j, ch) in rest.char_indices().skip(1) {
            match (q, ch) {
                (Some(c), x) if x == c => q = None,
                (None, '"' | '\'') => q = Some(ch),
                (None, '>') => { end = Some(j); break; }
                (None, '<') => return Err(format!("'<' inside a tag at {:?}", rest.chars().take(40).collect::<String>())),
                _ => {}
            }
        }
        let end = end.ok_or("unclosed tag")?;
        let tag = &rest[1..end];
        if let Some(name) = tag.strip_prefix('/') {
            let open = stack.pop().ok_or(format!("stray </{name}>"))?;
            if open != name.trim() { return Err(format!("</{name}> closes <{open}>")); }
        } else {
            let name: String = tag.chars().take_while(|c| !c.is_whitespace() && *c != '/').collect();
            if name.is_empty() { return Err("empty tag name".into()); }
            if stack.is_empty() { roots += 1; }
            if !tag.ends_with('/') { stack.push(name); }
        }
        rest = &rest[end + 1..];
    }
    if !stack.is_empty() { return Err(format!("unclosed {stack:?}")); }
    if roots != 1 { return Err(format!("{roots} root elements")); }
    Ok(())
}

/// Every id="..." in a document, in order.
fn ids(html: &str) -> Vec<String> {
    html.match_indices(" id=\"").map(|(i, _)| html[i + 5..].split('"').next().unwrap().to_string()).collect()
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap_or_else(|| panic!("not an object: {v}")).keys().cloned().collect()
}

fn set(names: &[&str]) -> BTreeSet<String> { names.iter().map(|s| s.to_string()).collect() }

// ------------------------------------------------------------------ esc

#[test]
fn esc_escapes_the_four_html_specials_exactly() {
    assert_eq!(esc(r#"<a href="x">Tom & Jerry</a>"#), "&lt;a href=&quot;x&quot;&gt;Tom &amp; Jerry&lt;/a&gt;");
    assert_eq!(esc(""), "");
    assert_eq!(esc("plain text · ünïcode ✓"), "plain text · ünïcode ✓");
}

#[test]
fn esc_escapes_ampersands_first_so_entities_are_not_mangled() {
    assert_eq!(esc("&lt;"), "&amp;lt;");
    assert_eq!(esc("<&>"), "&lt;&amp;&gt;");
}

#[test]
fn esc_leaves_single_quotes_alone_because_every_attribute_it_fills_is_double_quoted() {
    // the code's intent: only & < > " are escaped; callers put escaped text in text nodes or "..." attributes
    assert_eq!(esc("it's"), "it's");
    let html = html(&sample(), true);
    assert!(!html.contains("='"), "no single-quoted attribute in the report: esc would not protect it");
}

proptest! {
    #[test]
    fn esc_output_never_contains_raw_angle_brackets_or_double_quotes(s in any::<String>()) {
        let e = esc(&s);
        prop_assert!(!e.contains('<') && !e.contains('>') && !e.contains('"'));
    }

    #[test]
    fn esc_output_only_has_ampersands_that_start_its_own_entities(s in any::<String>()) {
        let e = esc(&s);
        for (i, _) in e.match_indices('&') {
            let tail = &e[i..];
            prop_assert!(["&amp;", "&lt;", "&gt;", "&quot;"].iter().any(|ent| tail.starts_with(ent)), "bare & in {:?}", e);
        }
    }

    #[test]
    fn esc_round_trips_through_unescaping(s in any::<String>()) {
        prop_assert_eq!(unesc(&esc(&s)), s);
    }

    #[test]
    fn esc_round_trips_markup_heavy_text(s in "[<>&\"'a-z;#/ ]{0,40}") {
        prop_assert_eq!(unesc(&esc(&s)), s);
    }
}

// ------------------------------------------------------------------ logo, ring, pill, fix tag

#[test]
fn logo_is_a_well_formed_svg_of_the_requested_height() {
    let l = logo(24);
    assert!(l.starts_with("<svg height=\"24\" role=\"img\" aria-label=\"Rot8\" style=\"display:block\" xmlns=\"http://www.w3.org/2000/svg\""), "{}", &l[..120]);
    assert!(l.trim_end().ends_with("</svg>"));
    well_formed(&l).unwrap();
    let root = &l[..l.find('>').unwrap()];
    assert_eq!(root.matches("height=").count(), 1, "one height on the root tag: {root}");
    assert!(root.contains("viewBox=\"-2 -2 379.52 178\""), "the wordmark keeps its own viewBox");
}

proptest! {
    #[test]
    fn logo_puts_any_height_on_the_root_tag_once(h in any::<u32>()) {
        let l = logo(h);
        let root = &l[..l.find('>').unwrap()];
        let want = format!("height=\"{h}\"");
        prop_assert!(root.contains(&want));
        prop_assert_eq!(l.matches("<svg").count(), 1);
        prop_assert_eq!(l.matches("</svg>").count(), 1);
    }
}

#[test]
fn logo_and_mark_assets_are_well_formed() {
    well_formed(LOGO).unwrap();
    well_formed(MARK).unwrap();
    well_formed(&foot_mark()).unwrap();
}

#[test]
fn foot_mark_has_its_own_gradient_id() {
    let m = foot_mark();
    assert!(m.starts_with("<svg width=\"22\" height=\"22\" aria-hidden=\"true\" "));
    assert!(m.contains("id=\"rot8-foot-a\"") && m.contains("url(#rot8-foot-a)"));
    assert!(!m.contains("id=\"a\"") && !m.contains("url(#a)"));
}

#[test]
fn ring_colours_by_score_band() {
    assert!(ring(100).contains("stroke=\"#079455\""));
    assert!(ring(80).contains("stroke=\"#079455\""));
    assert!(ring(79).contains("stroke=\"#f79009\""));
    assert!(ring(50).contains("stroke=\"#f79009\""));
    assert!(ring(49).contains("stroke=\"#dc6803\""));
    assert!(ring(0).contains("stroke=\"#dc6803\""));
}

#[test]
fn ring_fills_its_arc_in_proportion_to_the_score() {
    // radius 64, circumference 402.1
    assert!(ring(0).contains("stroke-dasharray=\"0.0 402.1\""));
    assert!(ring(50).contains("stroke-dasharray=\"201.1 402.1\""));
    assert!(ring(100).contains("stroke-dasharray=\"402.1 402.1\""));
    assert!(ring(42).contains("<b>42</b><span>/ 100</span>"));
}

#[test]
fn pill_uses_the_priority_class_icon_and_label() {
    let cases = [(Prio::Now, "now", "Rotate now"), (Prio::Next, "next", "Next"), (Prio::Later, "later", "Later"), (Prio::Vendor, "later", "Vendor"), (Prio::Safe, "safe", "Safe")];
    for (p, cls, label) in cases {
        let s = pill(p, None);
        assert!(s.starts_with(&format!("<span class=\"pill {cls}\"><svg ")), "{s}");
        assert!(s.ends_with(&format!("</svg>{label}</span>")), "{s}");
    }
    assert!(pill(Prio::Now, Some("Rotate now · #3")).ends_with("</svg>Rotate now · #3</span>"));
    assert!(pill(Prio::Next, Some("<b>")).ends_with("&lt;b&gt;</span>"), "custom text is escaped");
}

#[test]
fn fix_tag_marks_quick_wins_and_escapes_unknown_fixes() {
    assert_eq!(fix_tag("—"), "<span class=\"muted\">—</span>");
    assert!(fix_tag("Quick win").starts_with("<span class=\"fix quick\"><svg "));
    for f in ["Project", "Upgrade", "Retire", "Code change", "Planned", "Ask vendor", "Config change"] {
        let t = fix_tag(f);
        assert!(t.starts_with("<span class=\"fix\"><svg ") && t.ends_with(&format!("</svg>{f}</span>")), "{f}: {t}");
    }
    // an unknown fix has no icon and is escaped
    assert_eq!(fix_tag("<i>Other</i>"), "<span class=\"fix\">&lt;i&gt;Other&lt;/i&gt;</span>");
}

// ------------------------------------------------------------------ the sample scan, as the rules rank it

#[test]
fn sample_scan_ranks_as_the_decision_model_says() {
    let r = sample();
    let got: Vec<(&str, Prio, usize, &str)> = r.locks.iter().map(|l| (l.title.as_str(), l.priority, l.rank, l.fix.as_str())).collect();
    assert_eq!(got, vec![
        ("api.example.com", Prio::Now, 1, "Config change"),
        ("old.example.com", Prio::Now, 2, "Upgrade"),
        ("db.example.internal", Prio::Now, 3, "Config change"),
        ("Example Root CA", Prio::Now, 4, "Project"),
        ("nginx:1.25", Prio::Next, 0, "Upgrade"),
        ("server.key", Prio::Next, 0, "Code change"),
        ("sign.py", Prio::Later, 0, "Planned"),
        ("shop.example.com", Prio::Vendor, 0, "Ask vendor"),
        ("www.example.com", Prio::Safe, 0, "—"),
    ]);
    assert_eq!((r.counts.now, r.counts.next, r.counts.later, r.counts.vendor, r.counts.safe), (4, 2, 1, 1, 1));
    assert_eq!(r.findings, 9);
    assert_eq!(r.score, 42);
}

// ------------------------------------------------------------------ HTML report

#[test]
fn html_summary_shows_verdict_score_counts_and_lead() {
    let r = sample();
    let h = html(&r, false);
    assert!(h.starts_with("<!doctype html><html lang=\"en\">"));
    assert!(h.ends_with("</div></main></body></html>"));
    assert!(h.contains("<title>Rot8 · example.com</title>"));
    assert!(h.contains("<div class=\"kicker\">Readiness scan</div><h1>example.com</h1>"));
    assert!(h.contains(&format!("<div class=\"meta\">Checked {} · outside view and repositories</div>", esc(&r.when))));
    assert!(h.contains("<div class=\"verdict\">Not ready yet</div>"));
    assert!(h.contains("<p class=\"lead\">4 locks need rotating now, 2 of them config changes. 9 findings merged into 9 locks.</p>"));
    assert!(h.contains("<b>42</b><span>/ 100</span>"));
    assert!(h.contains("<div class=\"stat\"><b>9</b><span>locks</span></div>"));
    assert!(h.contains("<div class=\"stat now\"><b>4</b><span>rotate now</span></div>"));
    assert!(h.contains("<div class=\"stat\"><b>2</b><span>next</span></div>"));
    assert!(h.contains("<div class=\"stat\"><b>1</b><span>later</span></div>"));
    assert!(h.contains("<div class=\"stat\"><b>1</b><span>vendor</span></div>"));
    assert!(h.contains("<div class=\"stat safe\"><b>1</b><span>already safe</span></div>"));
}

#[test]
fn html_vendor_stat_only_shows_when_there_are_vendor_locks() {
    let r = crate::build_report("example.com", "scan", vec![ep("www.example.com", 443, "TLS 1.3", "X25519MLKEM768", true)], vec![], vec![], vec![], Some(30.0));
    let h = html(&r, false);
    assert!(!h.contains("<span>vendor</span>"));
    assert!(h.contains("<div class=\"verdict\">Ready</div>"), "one safe lock scores 100");
}

#[test]
fn html_verdict_bands_follow_the_score() {
    let mut r = sample();
    for (score, verdict) in [(100, "Ready"), (80, "Ready"), (79, "On the way"), (50, "On the way"), (49, "Not ready yet"), (0, "Not ready yet")] {
        r.score = score;
        assert!(html(&r, false).contains(&format!("<div class=\"verdict\">{verdict}</div>")), "score {score}");
    }
}

#[test]
fn html_for_an_empty_scan_says_nothing_found_and_has_no_tables_of_locks() {
    let r = crate::build_report("/work/empty", "scan", vec![], vec![], vec![run("rot8 file scan (keys, certs, configs, code)", "Code", "/work/empty", 3, "ok", "")], vec![], Some(30.0));
    let h = html(&r, false);
    assert!(h.contains("<div class=\"verdict\">Nothing found</div>"));
    assert!(h.contains("<p class=\"lead\">No RSA or elliptic-curve locks were found in what was scanned.</p>"));
    assert!(h.contains("<b>100</b><span>/ 100</span>"));
    assert!(!h.contains("<h2>Public endpoints</h2>"));
    assert!(!h.contains("<h2>Locks</h2>"));
    assert!(h.contains("<h2>What was scanned</h2>"));
    assert!(section(&h, "What was scanned").contains("<span class=\"muted\">none</span>"));
}

#[test]
fn html_lists_every_lock_in_rank_order_with_its_priority_label() {
    let r = sample();
    let h = html(&r, false);
    let rows = trs(section(&h, "Locks"));
    assert_eq!(rows.len(), r.locks.len());
    let labels = ["Rotate now · #1", "Rotate now · #2", "Rotate now · #3", "Rotate now · #4", "Next", "Next", "Later", "Vendor", "Safe"];
    for ((row, l), label) in rows.iter().zip(&r.locks).zip(labels) {
        assert!(row.contains(&format!("<b>{}</b><span>{}</span>", esc(&l.title), esc(&l.what))), "row for {}: {row}", l.title);
        assert!(row.contains(&format!("</svg>{label}</span>")), "{} should be labelled {label}", l.title);
        assert!(row.contains(&format!("<span class=\"mono\">{}</span>", esc(&l.algorithm))));
        assert!(row.contains(&esc(&l.action)));
        let n = l.hits.len();
        assert!(row.contains(&format!("<summary>Why · {}</summary>", if n == 1 { "1 rule".to_string() } else { format!("{n} rules") })));
        for hit in &l.hits { assert!(row.contains(&format!("<span class=\"r\">{}</span>", hit.rule))); }
        for p in &l.places { assert!(row.contains(&format!("<div title=\"{}\">", esc(&p.kind))) && row.contains(&format!("<span class=\"mono\">{}</span></div>", esc(&p.path)))); }
    }
}

#[test]
fn html_lock_rows_show_places_and_code_extract() {
    let r = sample();
    let h = html(&r, false);
    let locks = section(&h, "Locks");
    assert!(locks.contains("app/src/sign.py:12"));
    assert!(locks.contains("white-space:pre-wrap\">key = rsa.generate_private_key(65537, 2048)</div>"), "the code line is shown under Why");
    // the database lock
    let db = trs(locks).into_iter().find(|r| r.contains("<b>db.example.internal</b>")).unwrap();
    assert!(db.contains("<span>PostgreSQL · port 5432</span>"));
    assert!(db.contains("<span class=\"mono\">no TLS</span>"));
    assert!(db.contains("<div title=\"Database\">"));
    assert!(db.contains("Turn on TLS (ssl = on) and require it with hostssl lines in pg_hba.conf"));
    assert!(db.contains("<span class=\"r\">D1</span>"));
}

#[test]
fn html_endpoint_table_orders_by_priority_and_lists_unreachable_hosts() {
    let r = sample();
    let h = html(&r, false);
    let s = section(&h, "Public endpoints");
    let rows = trs(s);
    let hosts: Vec<&str> = rows.iter().map(|r| r.split("<b>").nth(1).unwrap().split("</b>").next().unwrap()).collect();
    assert_eq!(hosts, ["api.example.com", "old.example.com", "db.example.internal", "shop.example.com", "www.example.com"]);
    assert!(rows[0].contains("<span>:443 · 42 ms · found by crt.sh</span>"), "found-by leaves out the domain itself: {}", rows[0]);
    assert!(rows[0].contains("<span class=\"mono\">RSA 2048</span><br><span class=\"muted\" style=\"font-size:12px\">Example Issuing CA · to 2027-03-01</span>"));
    assert!(rows[0].contains("<span class=\"muted\">own server</span>"));
    assert!(rows[3].contains("Vercel<br><span class=\"muted\" style=\"font-size:12px\">platform-run</span>"));
    assert!(rows[4].contains("<span class=\"mono ok\">X25519MLKEM768</span>"), "post-quantum key exchange is marked ok");
    assert!(rows[1].contains("<span class=\"mono\">ECDHE P-256</span>"));
    assert!(s.contains("<br>Not reachable: down.example.com:443 (connection timed out)"));
    assert!(!rows.iter().any(|r| r.contains("down.example.com")));
}

#[test]
fn html_collapses_three_or_more_identical_endpoints_into_one_row() {
    let three: Vec<Endpoint> = ["a.example.com", "b.example.com", "c.example.com"].iter().map(|h| ep(h, 443, "TLS 1.3", "X25519MLKEM768", true)).collect();
    let h = html(&crate::build_report("example.com", "check", three, vec![], vec![], vec![], Some(30.0)), false);
    let rows = trs(section(&h, "Public endpoints"));
    assert_eq!(rows.len(), 1);
    assert!(rows[0].contains("<b>3 hosts, same setup</b><span>a.example.com, b.example.com, c.example.com</span><details><summary>Show all</summary>"));

    let two: Vec<Endpoint> = ["a.example.com", "b.example.com"].iter().map(|h| ep(h, 443, "TLS 1.3", "X25519MLKEM768", true)).collect();
    let h = html(&crate::build_report("example.com", "check", two, vec![], vec![], vec![], Some(30.0)), false);
    assert_eq!(trs(section(&h, "Public endpoints")).len(), 2, "two identical hosts stay separate");
}

#[test]
fn html_scanned_table_has_one_row_per_target_with_non_safe_lock_counts() {
    let r = sample();
    let h = html(&r, false);
    let rows = trs(section(&h, "What was scanned"));
    assert_eq!(rows.len(), 4);
    let expect = [("example.com", "Domain", "3"), ("databases and internal services", "Databases", "1"), ("/work/app", "Repository", "3"), ("nginx:1.25", "Image", "1")];
    for (row, (target, label, locks)) in rows.iter().zip(expect) {
        assert!(row.contains(&format!("overflow-wrap:anywhere\">{target}</b><span style=\"display:block;font-size:12.5px;color:var(--muted);margin-top:3px\">{label}</span>")), "{target}: {row}");
        assert!(row.ends_with(&format!("<td><b style=\"color:var(--ink)\">{locks}</b></td></tr>")), "{target} should count {locks} locks: {row}");
    }
    // engines per target, with units
    assert!(rows[0].contains("<b style=\"color:var(--ink)\">rot8 discovery + TLS probe (rustls + aws-lc-rs)</b> · 5 endpoints"));
    assert!(rows[2].contains("rot8 file scan (keys, certs, configs, code)</b> · 42 files"));
    assert!(rows[2].contains("cbomkit-theia</b> · 0 crypto assets"));
    assert!(rows[2].contains(">Not read: cbomkit-theia is not installed</div>"), "a failed engine says why, without the 'failed:' prefix");
    assert!(rows[1].contains("rot8 database and service TLS check</b> · 1 target<"), "databases are targets, not files: {}", rows[1]);
    assert!(rows[3].contains("rot8 image check (TLS library)</b> · 1 TLS package<"));
}

#[test]
fn html_shows_image_details_os_and_openssl_version() {
    let h = html(&sample(), false);
    let row = trs(section(&h, "What was scanned")).into_iter().find(|r| r.contains(">nginx:1.25</b>")).unwrap();
    assert!(row.contains("<div>Debian GNU/Linux 12 (bookworm) · OpenSSL 3.0.15 cannot offer X25519MLKEM768</div>"));
    let lock = trs(section(&h, "Locks")).into_iter().find(|r| r.contains("<b>nginx:1.25</b>")).unwrap();
    assert!(lock.contains("<span class=\"mono\">openssl 3.0.15-1~deb12u1</span>"));
    assert!(lock.contains("nginx:1.25 · package database"));
    assert!(lock.contains("Move to a base image with OpenSSL 3.5 or later"));
}

#[test]
fn html_report_file_uses_no_dashboard_assets_but_the_dashboard_table_shows_brand_logos() {
    let r = sample();
    let file = html(&r, false);
    assert!(!file.contains("/assets/brands/"), "the standalone report must work offline");
    let web = scanned_table_with(&r, true);
    assert!(web.contains("<img src=\"/assets/brands/nginx.svg\" width=\"20\" height=\"20\" alt=\"NGINX\""));
    assert!(web.contains("title=\"Debian\"><img src=\"/assets/brands/debian.svg\""), "the image's OS logo comes from the engine detail");
    assert!(web.contains("<img src=\"/assets/brands/github.svg\" width=\"18\" height=\"18\" alt=\"GitHub\""), "the repo is hosted on GitHub");
    assert_eq!(scanned_table(&r), scanned_table_with(&r, false));
}

#[test]
fn html_assumptions_list_notes_but_not_left_out_counts() {
    let h = html(&sample(), false);
    let s = section(&h, "Assumptions");
    assert!(s.contains("<div>Hostnames: 12 candidate names, 5 resolved.</div>"));
    assert!(s.contains("<div>Planning year 2030: RSA and ECC deprecated after 2030 and disallowed after 2035 (NIST IR 8547, draft).</div>"));
    assert!(!s.contains("left out of"));
}

#[test]
fn html_check_mode_counts_endpoints_and_hides_endpoint_locks_from_the_lock_table() {
    let eps: Vec<Endpoint> = sample_endpoints().into_iter().filter(|e| e.db.is_empty()).collect();
    let mx = finding("mx:Google", "Email · Google", "Mail exchanger mx.example.com", "SMTP TLS", "Outside", "mx.example.com", Class::VendorService { provider: "Google".into() });
    let r = crate::build_report("example.com", "check", eps, vec![mx], vec![sample_engines().remove(0)], vec![], Some(30.0));
    let h = html(&r, false);
    assert!(h.contains("<div class=\"kicker\">Readiness check · outside view</div>"));
    assert!(h.contains("· public endpoints only</div>"));
    assert!(h.contains("<p class=\"lead\">3 of 4 public endpoints use key exchange that a quantum computer could break later (1 of them run by a platform you would ask). Traffic recorded today could be read then.</p>"));
    assert!(h.contains("<div class=\"stat\"><b>4</b><span>endpoints</span></div>"), "check mode counts reachable endpoints");
    let locks = trs(section(&h, "Locks"));
    assert_eq!(locks.len(), 1, "endpoint locks are already in the endpoint table");
    assert!(locks[0].contains("<b>Email · Google</b>"));
    assert!(!h.contains("<section class=\"cta\">"), "no call to action in the report file");
    assert!(h.contains("<span class=\"muted\" style=\"font-size:13px\">Rot8 0.1 · by INI8 Labs</span>"));
    assert!(h.contains("<a href=\"#\" aria-label=\"Rot8\">"));
}

#[test]
fn html_check_mode_on_the_website_adds_navigation_and_the_scan_command() {
    let r = crate::build_report("example.com", "check", vec![ep("www.example.com", 443, "TLS 1.3", "X25519", false)], vec![], vec![], vec![], Some(30.0));
    let h = html(&r, true);
    assert!(h.contains("<a href=\"/\" aria-label=\"Rot8\">"));
    assert!(h.contains("<a class=\"btn\" href=\"/\">Check another domain</a><a class=\"btn dark\" href=\"/#review\">Book a readiness review</a>"));
    assert!(h.contains("<div class=\"cmd\">$ rot8 scan --domain example.com --repos ./code</div></section>"));
    // the website shows the call to action for checks only
    assert!(!html(&sample(), true).contains("<section class=\"cta\">"));
}

#[test]
fn html_check_mode_lead_covers_all_safe_and_nothing_reachable() {
    let ok = vec![ep("a.example.com", 443, "TLS 1.3", "X25519MLKEM768", true), ep("b.example.org", 443, "TLS 1.3", "X25519MLKEM768", true)];
    let h = html(&crate::build_report("example.com", "check", ok, vec![], vec![], vec![], Some(30.0)), false);
    assert!(h.contains("<p class=\"lead\">All 2 public endpoints already offer hybrid post-quantum key exchange.</p>"));

    let mut down = ep("a.example.com", 443, "", "", false);
    down.error = Some("refused".into());
    let h = html(&crate::build_report("example.com", "check", vec![down], vec![], vec![], vec![], Some(30.0)), false);
    assert!(h.contains("<p class=\"lead\">No public endpoint answered on port 443.</p>"));
    assert!(h.contains("<div class=\"stat\"><b>0</b><span>endpoints</span></div>"));
}

#[test]
fn html_has_unique_ids_and_every_gradient_reference_resolves() {
    for web in [false, true] {
        let h = html(&sample(), web);
        let ids = ids(&h);
        let unique: BTreeSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len(), "duplicate ids: {ids:?}");
        for (i, _) in h.match_indices("url(#") {
            let id = h[i + 5..].split(')').next().unwrap();
            assert!(ids.iter().any(|x| x == id), "url(#{id}) has no element");
        }
    }
}

/// Hostile text in every field that ends up on the page.
fn hostile() -> Report {
    let mut evil = ep("<script>alert(1)</script>.example.com", 443, "TLS 1.3", "X25519</style><b>", false);
    evil.provider = Some("Evil \"Cloud\" </style>".into());
    evil.cert = Some(cert("RSA 2048", "<img src=x onerror=alert(1)>", "2030-01-01"));
    evil.found_by = vec!["domain".into(), "<iframe src=x>".into()];
    let mut down = ep("<iframe src=x>.example.com", 443, "", "", false);
    down.error = Some("<b>timeout</b>".into());
    let mut key = finding("key:x", "<svg onload=alert(1)>", "what \"quoted\" & 'single'", "RSA</style>", "Repo\" onmouseover=\"alert(1)", "app/<x>/\"q\".pem", Class::PrivateKey);
    key.extra = Some("</style><script>steal()</script>".into());
    let img = finding("imgtls:evil/<img src=x>:1", "evil/<img src=x>:1", "TLS library in the image", "<blink>lib</blink>", "Image", "evil/<img src=x>:1 · package database",
                      Class::ImageTls { capable: false, summary: "<marquee>no</marquee>".into() });
    let engines = vec![
        run("'quoted' & <b>bold</b>", "Image", "evil/<img src=x>:1", 1, "failed: <blink>no</blink>", "<marquee>Debian</marquee>"),
        run("rot8 file scan (keys, certs, configs, code)", "Code", "/work/<x>", 1, "ok", "Hosted at <iframe>"),
    ];
    crate::build_report("example.com\"><script>alert(1)</script>", "check", vec![evil, down], vec![key, img], engines, vec!["<script>note()</script>".into()], Some(30.0))
}

#[test]
fn html_escapes_hostile_hostnames_paths_notes_images_and_targets() {
    let mut r = hostile();
    for mode in ["check", "scan"] {
        r.mode = mode.into();
        for web in [false, true] {
            let h = html(&r, web);
            for raw in ["<script", "<iframe", "<marquee", "<blink", "<svg onload", "<img src=x", "<x>", "\" onmouseover=\"", "<b>bold", "<b>timeout", "\"Cloud\""] {
                assert!(!h.contains(raw), "{mode}/{web}: raw {raw:?} in the report");
            }
            assert_eq!(h.matches("</style>").count(), 1, "only the page's own style block closes");
            assert!(h.contains("&lt;script&gt;alert(1)&lt;/script&gt;.example.com"));
            assert!(h.contains("<title>Rot8 · example.com&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;</title>"));
            assert!(h.contains("Repo&quot; onmouseover=&quot;alert(1)"));
            assert!(h.contains("&lt;marquee&gt;Debian&lt;/marquee&gt;"));
            assert!(h.contains("&lt;script&gt;note()&lt;/script&gt;"));
            if mode == "scan" { assert!(h.contains("&lt;/style&gt;&lt;script&gt;steal()&lt;/script&gt;")); }
        }
    }
    assert!(html(&hostile(), true).contains("<div class=\"cmd\">$ rot8 scan --domain example.com&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt; --repos ./code</div>"));
    let web = scanned_table_with(&hostile(), true);
    assert!(!web.contains("<img src=x") && !web.contains("<iframe"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn html_never_lets_markup_from_scan_data_through(s in any::<String>()) {
        let p = format!("<rot8x{s}\"rot8q");
        let mut e = ep(&p, 443, &p, &p, false);
        e.provider = Some(p.clone());
        e.cert = Some(cert(&p, &p, &p));
        e.found_by = vec![p.clone()];
        let mut down = ep(&p, 443, "", "", false);
        down.error = Some(p.clone());
        let mut f = finding(&format!("code:{p}"), &p, &p, &p, &p, &p, Class::CodeSignature);
        f.extra = Some(p.clone());
        let engines = vec![run(&p, "Image", &p, 1, &p, &p), run(&p, "Code", &p, 1, "ok", &p)];
        let mut r = crate::build_report(&p, "check", vec![e, down], vec![f], engines, vec![p.clone()], Some(30.0));
        r.when = p.clone();
        for mode in ["check", "scan"] {
            r.mode = mode.into();
            for web in [false, true] {
                let h = html(&r, web);
                prop_assert!(!h.contains("<rot8x"), "raw < from scan data");
                prop_assert!(!h.contains("\"rot8q"), "raw \" from scan data");
            }
        }
    }
}

// ------------------------------------------------------------------ JSON report

#[test]
fn json_report_keeps_its_field_names() {
    let v = serde_json::to_value(sample()).unwrap();
    assert_eq!(keys(&v), set(&["target", "when", "mode", "endpoints", "locks", "findings", "score", "counts", "engines", "notes"]));
    assert_eq!(keys(&v["counts"]), set(&["now", "next", "later", "vendor", "safe"]));
    assert_eq!(keys(&v["locks"][0]), set(&["id", "rank", "title", "what", "algorithm", "places", "internet_facing", "data_years", "assumed", "priority", "fix", "action", "hits", "extra"]));
    assert_eq!(keys(&v["locks"][0]["places"][0]), set(&["kind", "path", "how"]));
    assert_eq!(keys(&v["locks"][0]["hits"][0]), set(&["rule", "title", "detail", "effect"]));
    assert_eq!(keys(&v["endpoints"][0]), set(&["host", "port", "protocol", "kx", "pq", "suite", "cert", "error", "ms", "ip", "provider", "managed", "found_by", "db", "plaintext"]));
    assert_eq!(keys(&v["endpoints"][0]["cert"]), set(&["subject", "issuer", "key", "sig", "not_after", "not_after_year", "is_ca", "sha256", "quantum_safe", "sans"]));
    assert_eq!(keys(&v["engines"][0]), set(&["name", "what", "status", "items", "secs", "note", "target", "left_out", "detail"]));
    assert_eq!(v["locks"][0]["priority"], "Now");
    assert_eq!(v["locks"][0]["id"], "ep:api.example.com:443");
    assert_eq!(v["mode"], "scan");
    assert_eq!(v["score"], 42);
    let prios: Vec<&str> = v["locks"].as_array().unwrap().iter().map(|l| l["priority"].as_str().unwrap()).collect();
    assert_eq!(prios, ["Now", "Now", "Now", "Now", "Next", "Next", "Later", "Vendor", "Safe"]);
}

#[test]
fn json_report_round_trips_and_renders_the_same() {
    let r = sample();
    let s = serde_json::to_string_pretty(&r).unwrap();
    let back: Report = serde_json::from_str(&s).unwrap();
    assert_eq!(serde_json::to_string_pretty(&back).unwrap(), s);
    assert_eq!(html(&back, false), html(&r, false));
    assert_eq!(cbom(&back), cbom(&r));
}

#[test]
fn json_reports_from_older_scanners_still_load() {
    // no db / plaintext on endpoints, no note / target / left_out / detail on engines
    let old = r#"{"target":"example.com","when":"1 March 2026, 09:05 UTC","mode":"check",
      "endpoints":[{"host":"a.example.com","port":443,"protocol":"TLS 1.3","kx":"X25519","pq":false,"suite":"","cert":null,"error":null,"ms":5,"ip":"","provider":null,"managed":false,"found_by":[]}],
      "locks":[],"findings":0,"score":100,"counts":{"now":0,"next":0,"later":0,"vendor":0,"safe":0},
      "engines":[{"name":"rot8 discovery","what":"Outside","status":"ok","items":1,"secs":0.5}],"notes":[]}"#;
    let r: Report = serde_json::from_str(old).unwrap();
    assert_eq!((r.endpoints[0].db.as_str(), r.endpoints[0].plaintext), ("", false));
    assert_eq!((r.engines[0].target.as_str(), r.engines[0].left_out, r.engines[0].detail.as_str()), ("", 0, ""));
    assert!(html(&r, false).contains("<h1>example.com</h1>"));
    assert_eq!(cbom(&r)["metadata"]["timestamp"], "2026-03-01T09:05:00Z");
}

// ------------------------------------------------------------------ CBOM

fn is_uuid_urn(s: &str) -> bool {
    let Some(u) = s.strip_prefix("urn:uuid:") else { return false };
    let b = u.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { *c == b'-' } else { c.is_ascii_digit() || (b'a'..=b'f').contains(c) })
        && (b'1'..=b'5').contains(&b[14])
        && b"89ab".contains(&b[19])
}

fn is_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 20 && b.iter().enumerate().all(|(i, c)| match i { 4 | 7 => *c == b'-', 10 => *c == b'T', 13 | 16 => *c == b':', 19 => *c == b'Z', _ => c.is_ascii_digit() })
}

/// The structure CycloneDX 1.6 asks for, as far as Rot8 uses it.
fn assert_valid_cbom(c: &Value) {
    assert_eq!(c["bomFormat"], "CycloneDX");
    assert_eq!(c["specVersion"], "1.6");
    assert_eq!(c["version"], 1);
    let serial = c["serialNumber"].as_str().expect("serialNumber");
    assert!(is_uuid_urn(serial), "serialNumber {serial}");
    let m = &c["metadata"];
    if let Some(ts) = m.get("timestamp") { assert!(is_rfc3339_utc(ts.as_str().unwrap()), "timestamp {ts}"); }
    let tool = &m["tools"]["components"][0];
    assert_eq!((tool["type"].as_str(), tool["name"].as_str(), tool["publisher"].as_str()), (Some("application"), Some("rot8"), Some("INI8 Labs")));
    assert_eq!(m["component"]["type"], "application");
    assert!(m["component"]["name"].is_string());
    let comps = c["components"].as_array().expect("components");
    let mut refs = BTreeSet::new();
    for comp in comps {
        assert_eq!(comp["type"], "cryptographic-asset");
        let r = comp["bom-ref"].as_str().expect("bom-ref");
        assert!(refs.insert(r.to_string()), "duplicate bom-ref {r}");
        assert!(!comp["name"].as_str().unwrap().is_empty());
        let cp = &comp["cryptoProperties"];
        match cp["assetType"].as_str().expect("assetType") {
            "protocol" => assert!(["tls", "ssh"].contains(&cp["protocolProperties"]["type"].as_str().unwrap())),
            "certificate" => { assert!(cp["certificateProperties"]["subjectName"].is_string()); assert_eq!(cp["certificateProperties"]["certificateFormat"], "X.509"); }
            "related-crypto-material" => assert_eq!(cp["relatedCryptoMaterialProperties"]["type"], "private-key"),
            "algorithm" => assert!(["key-agree", "pke", "signature"].contains(&cp["algorithmProperties"]["primitive"].as_str().unwrap())),
            other => panic!("assetType {other}"),
        }
        for o in comp["evidence"]["occurrences"].as_array().unwrap() { assert!(o["location"].is_string()); }
        for p in comp["properties"].as_array().unwrap() {
            assert_eq!(keys(p), set(&["name", "value"]));
            assert!(p["name"].as_str().unwrap().starts_with("rot8:") && p["value"].is_string());
        }
    }
    // every dependency edge (if the BOM has a graph) points at a component that exists
    let mut known = refs.clone();
    if let Some(r) = m["component"].get("bom-ref").and_then(|r| r.as_str()) { known.insert(r.to_string()); }
    for d in c.get("dependencies").and_then(|d| d.as_array()).into_iter().flatten() {
        assert!(known.contains(d["ref"].as_str().unwrap()), "dependency on unknown {d}");
        for x in d["dependsOn"].as_array().into_iter().flatten() { assert!(known.contains(x.as_str().unwrap()), "dependsOn unknown {x}"); }
    }
}

#[test]
fn cbom_is_valid_cyclonedx_with_one_component_per_lock() {
    let r = sample();
    let c = cbom(&r);
    assert_valid_cbom(&c);
    assert_eq!(keys(&c), set(&["bomFormat", "specVersion", "serialNumber", "version", "metadata", "components"]));
    assert_eq!(c["metadata"]["component"]["name"], "example.com");
    assert_eq!(c["metadata"]["timestamp"].as_str(), rfc3339(&r.when).as_deref());
    let comps = c["components"].as_array().unwrap();
    assert_eq!(comps.len(), r.locks.len());
    for (i, (comp, l)) in comps.iter().zip(&r.locks).enumerate() {
        assert_eq!(comp["bom-ref"], format!("rot8-{i}"));
        assert_eq!(comp["name"], format!("{} · {}", l.title, l.algorithm));
        let locs: Vec<&str> = comp["evidence"]["occurrences"].as_array().unwrap().iter().map(|o| o["location"].as_str().unwrap()).collect();
        assert_eq!(locs, l.places.iter().map(|p| p.path.as_str()).collect::<Vec<_>>());
        let props: Vec<(&str, &str)> = comp["properties"].as_array().unwrap().iter().map(|p| (p["name"].as_str().unwrap(), p["value"].as_str().unwrap())).collect();
        let rules = l.hits.iter().map(|h| h.rule.as_str()).collect::<Vec<_>>().join(",");
        assert_eq!(props, vec![("rot8:priority", l.priority.label()), ("rot8:fix", l.fix.as_str()), ("rot8:action", l.action.as_str()), ("rot8:rules", rules.as_str())]);
    }
}

#[test]
fn cbom_of_an_empty_scan_is_still_valid() {
    let r = crate::build_report("/work/empty", "scan", vec![], vec![], vec![], vec![], Some(30.0));
    let c = cbom(&r);
    assert_valid_cbom(&c);
    assert_eq!(c["components"], serde_json::json!([]));
}

#[test]
fn cbom_classifies_each_kind_of_lock() {
    let mut ssh = ep("ssh.example.com", 22, "SSH", "curve25519-sha256", false);
    ssh.cert = None;
    let findings = vec![
        finding("cfg:app/nginx.conf", "nginx.conf", "TLS server config (nginx)", "X25519", "Config", "app/nginx.conf:3", Class::TlsConfig { pq: false, tls13: true, line: None }),
        finding("sshcfg:app/sshd_config", "sshd_config", "SSH server config", "curve25519-sha256", "Config", "app/sshd_config", Class::SshConfig { pq: false }),
        finding("cert:leaf|2027", "leaf.example.com", "Certificate", "ECDSA P-256", "Repo", "app/leaf.pem", Class::Certificate { is_ca: false, year: 2027, quantum_safe: false }),
        finding("key:app/k.pem", "k.pem", "Private key", "EC P-256", "Repo", "app/k.pem", Class::PrivateKey),
        finding("code:a.go:ECDH", "a.go", "Key agreement with elliptic curves", "ECDH", "Code", "app/a.go:3", Class::CodeKeyExchange),
        finding("code:b.py:RSA encryption", "b.py", "Encrypts data with RSA", "RSA encryption", "Code", "app/b.py:9", Class::CodeEncryption),
        finding("code:c.js:JWT", "c.js", "Signs tokens with RSA or ECDSA", "JWT RSA/ECDSA", "Code", "app/c.js:1", Class::CodeToken),
        finding("dbconn:app/.env:postgres://db.example.internal", "postgres://db.example.internal", "PostgreSQL connection string without TLS", "no TLS required", "Config", "app/.env:2", Class::DbConn { kind: "PostgreSQL".into() }),
        finding("mx:Google", "Email · Google", "Mail exchanger mx.example.com", "SMTP TLS", "Outside", "mx.example.com", Class::VendorService { provider: "Google".into() }),
        finding("imgtls:redis:7", "redis:7", "TLS library in the image", "openssl 3.5.1", "Image", "redis:7 · package database", Class::ImageTls { capable: true, summary: "ok".into() }),
    ];
    let r = crate::build_report("example.com", "scan", vec![ep("api.example.com", 443, "TLS 1.3", "X25519", false), ssh], findings, vec![], vec![], Some(30.0));
    let c = cbom(&r);
    assert_valid_cbom(&c);
    let kind = |id: &str| {
        let i = r.locks.iter().position(|l| l.id == id).unwrap_or_else(|| panic!("no lock {id}"));
        let cp = &c["components"][i]["cryptoProperties"];
        let detail = ["protocolProperties", "certificateProperties", "relatedCryptoMaterialProperties", "algorithmProperties"].iter().find_map(|k| cp.get(*k)).cloned().unwrap();
        (cp["assetType"].as_str().unwrap().to_string(), detail)
    };
    let proto = |t: &str| ("protocol".to_string(), serde_json::json!({"type": t}));
    assert_eq!(kind("ep:api.example.com:443"), proto("tls"));
    assert_eq!(kind("ep:ssh.example.com:22"), proto("ssh"));
    assert_eq!(kind("cfg:app/nginx.conf"), proto("tls"));
    assert_eq!(kind("sshcfg:app/sshd_config"), proto("ssh"));
    assert_eq!(kind("dbconn:app/.env:postgres://db.example.internal"), proto("tls"));
    assert_eq!(kind("mx:Google"), proto("tls"));
    assert_eq!(kind("imgtls:redis:7"), proto("tls"));
    assert_eq!(kind("cert:leaf|2027"), ("certificate".into(), serde_json::json!({"subjectName": "leaf.example.com", "certificateFormat": "X.509"})));
    assert_eq!(kind("key:app/k.pem"), ("related-crypto-material".into(), serde_json::json!({"type": "private-key"})));
    assert_eq!(kind("code:a.go:ECDH"), ("algorithm".into(), serde_json::json!({"primitive": "key-agree"})));
    assert_eq!(kind("code:b.py:RSA encryption"), ("algorithm".into(), serde_json::json!({"primitive": "pke"})));
    assert_eq!(kind("code:c.js:JWT"), ("algorithm".into(), serde_json::json!({"primitive": "signature"})));
}

#[test]
fn cbom_is_deterministic_for_the_same_report() {
    let r = sample();
    let a = serde_json::to_string_pretty(&cbom(&r)).unwrap();
    assert_eq!(a, serde_json::to_string_pretty(&cbom(&r)).unwrap());
    assert_eq!(a, serde_json::to_string_pretty(&cbom(&r.clone())).unwrap());
    let back: Report = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
    assert_eq!(a, serde_json::to_string_pretty(&cbom(&back)).unwrap(), "a report read back from JSON gives the same CBOM");
}

#[test]
fn cbom_serial_number_changes_with_the_report() {
    let r = sample();
    let mut other = r.clone();
    other.target = "example.org".into();
    let mut later = r.clone();
    later.when = "5 December 2026, 10:21 UTC".into();
    let serials: BTreeSet<String> = [&r, &other, &later].into_iter().map(serial_number).collect();
    assert_eq!(serials.len(), 3);
    for s in &serials { assert!(is_uuid_urn(s), "{s}"); }
}

#[test]
fn cbom_leaves_out_a_timestamp_it_cannot_read() {
    let mut r = sample();
    r.when = "yesterday".into();
    let c = cbom(&r);
    assert!(c["metadata"].get("timestamp").is_none());
    assert_valid_cbom(&c);
}

#[test]
fn rfc3339_reads_the_scanner_time_format() {
    assert_eq!(rfc3339("4 December 2026, 10:20 UTC").as_deref(), Some("2026-12-04T10:20:00Z"));
    assert_eq!(rfc3339("29 February 2028, 00:00 UTC").as_deref(), Some("2028-02-29T00:00:00Z"));
    assert_eq!(rfc3339("31 January 2026, 23:59 UTC").as_deref(), Some("2026-01-31T23:59:00Z"));
    let now = crate::now_string();
    assert!(rfc3339(&now).is_some_and(|t| is_rfc3339_utc(&t)), "{now}");
}

#[test]
fn rfc3339_rejects_anything_else() {
    for bad in ["", "yesterday", "2026-12-04T10:20:00Z", "4 Dec 2026, 10:20 UTC", "4 December 2026 10:20 UTC", "4 December 2026, 10:20 CET",
                "31 February 2026, 10:20 UTC", "29 February 2026, 10:20 UTC", "0 May 2026, 10:20 UTC", "4 December 2026, 24:00 UTC",
                "4 December 2026, 10:60 UTC", "4 December 26, 10:20 UTC", "4 December 2026, 1020 UTC", "4 december 2026, 10:20 UTC", "-4 December 2026, 10:20 UTC"] {
        assert_eq!(rfc3339(bad), None, "{bad:?}");
    }
}

proptest! {
    #[test]
    fn rfc3339_round_trips_every_valid_time(y in 1970i32..=9999, m in 1u8..=12, d in 1u8..=31, h in 0u8..24, min in 0u8..60) {
        let month = time::Month::try_from(m).unwrap();
        prop_assume!(time::Date::from_calendar_date(y, month, d).is_ok());
        let when = format!("{d} {month} {y}, {h:02}:{min:02} UTC");
        prop_assert_eq!(rfc3339(&when), Some(format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:00Z")));
    }

    #[test]
    fn rfc3339_never_panics(s in any::<String>()) {
        if let Some(t) = rfc3339(&s) { prop_assert!(is_rfc3339_utc(&t)); }
    }
}
