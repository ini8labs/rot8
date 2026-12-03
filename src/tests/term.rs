//! Tests for `term` (a child module of it, so private items are reachable via `super::`).
//! The output functions are tested through their pure text builders with an explicit palette:
//! whether `cargo test` runs on a terminal must not change the result.
#![allow(unused_imports)]
use super::*;
use proptest::prelude::*;
use serde_json::{json, Value};

fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' && it.peek() == Some(&'[') {
            it.next();
            for x in it.by_ref() { if x.is_ascii_alphabetic() { break; } }
        } else {
            out.push(c);
        }
    }
    out
}

fn lock(title: &str, algorithm: &str, priority: Prio, fix: &str) -> Lock {
    Lock { id: format!("t:{title}"), rank: 0, title: title.into(), what: "w".into(), algorithm: algorithm.into(), places: vec![], internet_facing: false,
           data_years: 10.0, assumed: true, priority, fix: fix.into(), action: "a".into(), hits: vec![], extra: None }
}

fn report(findings: usize, locks: Vec<Lock>, counts: Counts, score: u32, notes: &[&str]) -> Report {
    Report { target: "example.com".into(), when: "4 December 2026, 10:20 UTC".into(), mode: "scan".into(), endpoints: vec![], locks, findings, score, counts,
             engines: vec![], notes: notes.iter().map(|s| s.to_string()).collect() }
}

fn counts(now: usize, next: usize, later: usize, vendor: usize, safe: usize) -> Counts { Counts { now, next, later, vendor, safe } }

fn out(v: Value) -> Option<Shown> { event_out(&v, &PLAIN, &mut 0) }

fn lines(v: Value) -> Vec<String> {
    match out(v.clone()) { Some(Shown::Lines(l)) => l, other => panic!("{v} should print lines, got {other:?}") }
}

// ------------------------------------------------------------------ colour

#[test]
fn plain_palette_has_no_escape_codes_and_colour_palette_has_them() {
    for p in [PLAIN.reset, PLAIN.bold, PLAIN.dim, PLAIN.red, PLAIN.amber, PLAIN.green, PLAIN.sky, PLAIN.grey] { assert_eq!(p, ""); }
    for p in [COLOR.reset, COLOR.bold, COLOR.dim, COLOR.red, COLOR.amber, COLOR.green, COLOR.sky, COLOR.grey] { assert!(p.starts_with("\x1b["), "{p:?}"); }
}

#[test]
fn colour_is_only_used_when_output_is_live() {
    // tests may or may not run on a terminal; whichever it is, the palette follows it
    let p = pal();
    assert_eq!(p.reset.is_empty(), !live());
}

#[test]
fn summary_without_colour_has_no_escape_codes() {
    let r = report(9, vec![lock("api.example.com", "X25519", Prio::Now, "Config change")], counts(1, 0, 0, 0, 0), 30, &["a note"]);
    let s = summary_text(&r, "rot8-out", &PLAIN);
    assert!(!s.contains('\x1b'), "{s:?}");
    let c = summary_text(&r, "rot8-out", &COLOR);
    assert!(c.contains('\x1b'));
    assert_eq!(strip_ansi(&c), s, "colour changes nothing but the escape codes");
}

#[test]
fn header_names_the_mode_with_or_without_colour() {
    assert_eq!(header_text("check", &PLAIN), format!("\n  ROT8 0.1  post-quantum readiness check{}by INI8 Labs\n", " ".repeat(26)));
    assert!(header_text("scan", &PLAIN).contains("post-quantum readiness scan "));
    assert!(header_text("anything", &PLAIN).contains("post-quantum readiness scan "));
    assert_eq!(strip_ansi(&header_text("check", &COLOR)), header_text("check", &PLAIN));
}

// ------------------------------------------------------------------ pluralisation

#[test]
fn plural_says_one_lock_and_two_locks() {
    assert_eq!(plural(0, "lock", "locks"), "0 locks");
    assert_eq!(plural(1, "lock", "locks"), "1 lock");
    assert_eq!(plural(2, "lock", "locks"), "2 locks");
    assert_eq!(plural(1, "public host", "public hosts"), "1 public host");
}

#[test]
fn summary_counts_one_finding_and_one_lock_in_the_singular() {
    let r = report(1, vec![lock("a", "RSA", Prio::Later, "Planned")], counts(0, 0, 1, 0, 0), 70, &[]);
    let s = summary_text(&r, "out", &PLAIN);
    assert!(s.starts_with("\n  1 finding  →  1 lock after merging duplicates    readiness 70/100\n\n"), "{s:?}");
}

#[test]
fn summary_first_line_has_findings_locks_after_merging_and_readiness() {
    let locks = (0..9).map(|i| lock(&format!("l{i}"), "RSA", Prio::Safe, "—")).collect();
    let s = summary_text(&report(12, locks, counts(0, 0, 0, 0, 9), 100, &[]), "out", &PLAIN);
    assert!(s.starts_with("\n  12 findings  →  9 locks after merging duplicates    readiness 100/100\n\n"), "{s:?}");
    let s = summary_text(&report(0, vec![], counts(0, 0, 0, 0, 0), 100, &[]), "out", &PLAIN);
    assert!(s.starts_with("\n  0 findings  →  0 locks after merging duplicates    readiness 100/100\n\n"), "{s:?}");
}

// ------------------------------------------------------------------ bars

#[test]
fn summary_bars_are_proportional_to_the_largest_count() {
    let s = summary_text(&report(9, vec![], counts(4, 2, 1, 1, 1), 42, &[]), "out", &PLAIN);
    let bar = |n: usize| "█".repeat(n);
    assert!(s.contains(&format!("\n  Rotate now      4  {}\n", bar(40))), "{s}");
    assert!(s.contains(&format!("\n  Next            2  {}\n", bar(20))));
    assert!(s.contains(&format!("\n  Later           1  {}\n", bar(10))));
    assert!(s.contains(&format!("\n  Vendor          1  {}\n", bar(10))));
    assert!(s.contains(&format!("\n  Safe            1  {}\n", bar(10))));
}

#[test]
fn summary_hides_the_vendor_bar_when_there_are_none_and_draws_empty_bars_for_zero() {
    let s = summary_text(&report(0, vec![], counts(0, 0, 0, 0, 0), 100, &[]), "out", &PLAIN);
    assert!(!s.contains("Vendor"));
    assert!(s.contains("\n  Rotate now      0  \n") && s.contains("\n  Safe            0  \n"), "{s}");
}

#[test]
fn bar_len_hits_the_boundaries() {
    assert_eq!(bar_len(0, 0), 0);
    assert_eq!(bar_len(0, 7), 0);
    assert_eq!(bar_len(7, 7), 40);
    assert_eq!(bar_len(1, 1000), 1, "anything above zero shows");
    assert_eq!(bar_len(1, 3), 14, "13.3 rounds up");
    assert_eq!(bar_len(usize::MAX, usize::MAX), 40);
    assert_eq!(bar_len(usize::MAX - 1, usize::MAX), 40);
    assert_eq!(bar_len(50, 10), 40, "never wider than the full bar, even with a bad max");
}

proptest! {
    #[test]
    fn bar_len_never_overflows_and_is_the_rounded_up_share(max in 0usize..1_000_000, frac in 0.0f64..=1.0) {
        let n = (max as f64 * frac) as usize;
        let l = bar_len(n, max);
        prop_assert!(l <= 40);
        prop_assert_eq!(l == 0, n == 0);
        if max > 0 { prop_assert_eq!(l, (n * 40).div_ceil(max)); }
        if n == max && max > 0 { prop_assert_eq!(l, 40); }
    }

    #[test]
    fn bar_len_grows_with_the_count(max in 1usize..10_000, a in 0usize..10_000, b in 0usize..10_000) {
        let (lo, hi) = (a.min(b).min(max), a.max(b).min(max));
        prop_assert!(bar_len(lo, max) <= bar_len(hi, max));
    }

    #[test]
    fn summary_bars_never_exceed_forty_cells(now in 0usize..5000, next in 0usize..5000, later in 0usize..5000, vendor in 0usize..5000, safe in 0usize..5000) {
        let s = summary_text(&report(0, vec![], counts(now, next, later, vendor, safe), 50, &[]), "out", &PLAIN);
        let biggest = [now, next, later, vendor, safe].into_iter().max().unwrap();
        let widths: Vec<usize> = s.lines().filter(|l| l.contains("  ") && (l.contains("Rotate now") || l.contains("Next ") || l.contains("Later") || l.contains("Vendor") || l.contains("Safe")))
            .map(|l| l.matches('█').count()).collect();
        prop_assert!(widths.iter().all(|w| *w <= 40));
        if biggest > 0 { prop_assert_eq!(widths.iter().max().copied(), Some(40)); }
    }
}

// ------------------------------------------------------------------ top locks

#[test]
fn summary_lists_the_top_five_locks_that_are_not_safe() {
    let mut locks = vec![lock("safe.example.com", "X25519MLKEM768", Prio::Safe, "—")];
    for (i, p) in [Prio::Now, Prio::Now, Prio::Next, Prio::Later, Prio::Vendor, Prio::Next].into_iter().enumerate() {
        locks.push(lock(&format!("lock{i}.example.com"), "RSA 2048", p, "Quick win"));
    }
    let s = summary_text(&report(7, locks, counts(2, 2, 1, 1, 1), 40, &[]), "out", &PLAIN);
    let top: Vec<&str> = s.lines().filter(|l| l.contains(".example.com")).collect();
    assert_eq!(top.len(), 5, "{s}");
    assert_eq!(top[0], format!("  Top  {:<10} {:<34} {:<26} quick win", "Rotate now", "lock0.example.com", "RSA 2048"));
    assert_eq!(top[1], format!("       {:<10} {:<34} {:<26} quick win", "Rotate now", "lock1.example.com", "RSA 2048"));
    assert!(top[2].starts_with("       Next       lock2.example.com"));
    assert!(top[4].starts_with("       Vendor     lock4.example.com"));
    assert!(!s.contains("safe.example.com") && !s.contains("lock5.example.com"));
}

#[test]
fn summary_truncates_long_titles_and_algorithms_to_their_columns() {
    let title = "t".repeat(50);
    let alg = "a".repeat(40);
    let s = summary_text(&report(1, vec![lock(&title, &alg, Prio::Now, "Project")], counts(1, 0, 0, 0, 0), 0, &[]), "out", &PLAIN);
    let line = s.lines().find(|l| l.starts_with("  Top")).unwrap();
    assert_eq!(line, format!("  Top  Rotate now {}… {}… project", "t".repeat(33), "a".repeat(25)));
    // exactly at the width: kept whole
    let s = summary_text(&report(1, vec![lock(&"u".repeat(34), "RSA", Prio::Now, "Project")], counts(1, 0, 0, 0, 0), 0, &[]), "out", &PLAIN);
    assert!(s.contains(&format!(" {} ", "u".repeat(34))) && !s.contains('…'));
}

#[test]
fn summary_names_the_three_output_files_and_prints_every_note() {
    let s = summary_text(&report(0, vec![], counts(0, 0, 0, 0, 0), 100, &["Planning year 2030.", "3 public root CAs left out of /work/app"]), "/tmp/rot8 out", &PLAIN);
    assert!(s.contains("\n  Report  /tmp/rot8 out/rot8-report.html\n  CBOM    /tmp/rot8 out/rot8-cbom.json  CycloneDX 1.6\n  JSON    /tmp/rot8 out/rot8-report.json\n"), "{s}");
    assert!(s.ends_with("rot8-report.json\n  Planning year 2030.\n  3 public root CAs left out of /work/app\n\n"), "{s:?}");
}

// ------------------------------------------------------------------ trunc and pad

#[test]
fn trunc_keeps_short_text_and_cuts_long_text_with_an_ellipsis() {
    assert_eq!(trunc("abc", 3), "abc");
    assert_eq!(trunc("abcd", 3), "ab…");
    assert_eq!(trunc("", 0), "");
    assert_eq!(trunc("ünïcödé", 4), "ünï…", "cuts on characters, not bytes");
    assert_eq!(trunc("abc", 1), "…");
}

#[test]
fn trunc_to_zero_width_is_empty_instead_of_panicking() {
    assert_eq!(trunc("abc", 0), "");
    assert_eq!(pad("abc", 1), " ");
    assert_eq!(pad("abc", 0), " ");
}

#[test]
fn pad_fills_or_cuts_to_the_column() {
    assert_eq!(pad("ab", 5), "ab   ");
    assert_eq!(pad("abcde", 5), "abc… ");
    assert_eq!(pad("abcd", 5), "abcd ");
}

proptest! {
    #[test]
    fn trunc_never_exceeds_the_width(s in any::<String>(), n in 0usize..80) {
        let t = trunc(&s, n);
        prop_assert!(t.chars().count() <= n);
        if s.chars().count() <= n { prop_assert_eq!(&t, &s); }
        else if n > 0 {
            prop_assert!(t.ends_with('…'));
            let keep: String = s.chars().take(n - 1).collect();
            prop_assert!(t.starts_with(&keep));
        }
    }

    #[test]
    fn pad_is_always_exactly_the_column_width(s in any::<String>(), n in 1usize..80) {
        prop_assert_eq!(pad(&s, n).chars().count(), n);
    }
}

// ------------------------------------------------------------------ engine lines

fn engine_run(name: &str, what: &str, items: usize, status: &str) -> EngineRun {
    EngineRun { name: name.into(), what: what.into(), items, status: status.into(), secs: 2.345, target: "example.com".into(), ..Default::default() }
}

#[test]
fn engine_line_shows_items_with_units_and_seconds() {
    let l = engine_line(&engine_run("rot8 discovery + TLS probe (rustls + aws-lc-rs)", "Outside", 12, "ok"), &PLAIN);
    assert_eq!(l, format!("  ✓ {:<9} {:<30} {:<18} 2.3s", "Outside", "rot8 discovery + TLS probe (rustls + aws-lc-rs)", "12 endpoints"));
    let units = [("x", "Outside", "endpoint"), ("x", "Databases", "target"), ("cbomkit-theia", "Code", "asset"), ("rot8 image check (TLS library)", "Image", "TLS package"), ("rot8 file scan", "Code", "file")];
    for (name, what, unit) in units {
        assert!(engine_line(&engine_run(name, what, 1, "ok"), &PLAIN).contains(&format!(" 1 {unit} ")), "{name}/{what}");
        assert!(engine_line(&engine_run(name, what, 2, "ok"), &PLAIN).contains(&format!(" 2 {unit}s")), "{name}/{what}");
    }
}

#[test]
fn engine_line_shows_the_failure_instead_of_the_time() {
    let l = engine_line(&engine_run("cbomkit-theia", "Code", 0, "failed: not installed"), &PLAIN);
    assert!(l.starts_with("  ! Code      cbomkit-theia"), "{l}");
    assert!(l.ends_with(" failed: not installed"), "{l}");
    assert!(!engine_line(&engine_run("cbomkit-theia", "Code", 0, "failed: x"), &COLOR).is_empty());
}

#[test]
fn engine_warning_only_for_failures_other_than_cbomkit_theia() {
    assert_eq!(engine_warning(&engine_run("rot8 file scan", "Code", 3, "ok"), &PLAIN), None);
    assert_eq!(engine_warning(&engine_run("cbomkit-theia", "Code", 0, "failed: not installed"), &PLAIN), None);
    assert_eq!(engine_warning(&engine_run("rot8 image check (TLS library)", "Image", 0, "failed: 401"), &PLAIN).as_deref(),
               Some("  ! rot8 image check (TLS library) · example.com: failed: 401"));
}

// ------------------------------------------------------------------ live events

#[test]
fn now_events_replace_the_spinner_text() {
    assert_eq!(out(json!({"t": "now", "text": "Checking 5 public endpoints"})), Some(Shown::Status("Checking 5 public endpoints".into())));
    assert_eq!(out(json!({"t": "now", "text": "Scanning /work/app", "sub": "Keys and certificates"})), Some(Shown::Status("Scanning /work/app · Keys and certificates".into())));
}

#[test]
fn hosts_event_counts_hosts_and_candidates_in_the_right_number() {
    assert_eq!(lines(json!({"t": "hosts", "count": 5, "candidates": 312})), ["  Outside     5 public hosts from 312 candidate names"]);
    assert_eq!(lines(json!({"t": "hosts", "count": 1, "candidates": 1})), ["  Outside     1 public host from 1 candidate name"]);
}

#[test]
fn database_endpoints_say_plaintext_classical_or_post_quantum() {
    let db = |extra: Value| { let mut v = json!({"t": "endpoint", "host": "db.example.internal", "port": 5432, "db": "PostgreSQL", "kx": "X25519", "pq": false, "plaintext": false, "error": null});
                              for (k, x) in extra.as_object().unwrap() { v[k] = x.clone(); } lines(v).remove(0) };
    let head = format!("  Database    {{}} {}{}", pad("db.example.internal:5432", 32), pad("PostgreSQL", 12));
    assert_eq!(db(json!({})), head.replace("{}", "✗") + "X25519 (classical)");
    assert_eq!(db(json!({"pq": true, "kx": "X25519MLKEM768"})), head.replace("{}", "✓") + "X25519MLKEM768");
    assert_eq!(db(json!({"plaintext": true})), head.replace("{}", "✗") + "no TLS: accepts plaintext");
    assert_eq!(db(json!({"error": "connection refused"})), head.replace("{}", "–") + "no answer");
}

#[test]
fn public_endpoints_show_a_mark_key_exchange_and_who_serves_them() {
    let e = |pq: bool, kx: &str, provider: Value, error: Value| lines(json!({"t": "endpoint", "host": "api.example.com", "port": 443, "kx": kx, "pq": pq, "provider": provider, "error": error})).remove(0);
    assert_eq!(e(true, "X25519MLKEM768", json!("Cloudflare"), Value::Null), format!("    ✓ {}{}Cloudflare", pad("api.example.com", 34), pad("X25519MLKEM768", 20)));
    assert_eq!(e(false, "X25519", Value::Null, Value::Null), format!("    ✗ {}{}own server", pad("api.example.com", 34), pad("X25519", 20)));
    assert_eq!(e(false, "", Value::Null, json!("timed out")), format!("    – {}{}own server", pad("api.example.com", 34), pad("no answer", 20)));
}

#[test]
fn after_twenty_five_endpoints_only_problems_are_listed() {
    let ok = json!({"t": "endpoint", "host": "ok.example.com", "kx": "X25519MLKEM768", "pq": true});
    let bad = json!({"t": "endpoint", "host": "bad.example.com", "kx": "X25519", "pq": false});
    let mut shown = 0;
    for _ in 0..25 { assert!(event_out(&ok, &PLAIN, &mut shown).is_some()); }
    assert_eq!(shown, 25);
    assert_eq!(event_out(&ok, &PLAIN, &mut shown), None, "the 26th post-quantum endpoint is not listed");
    assert_eq!(shown, 25);
    assert!(event_out(&bad, &PLAIN, &mut shown).is_some(), "classical endpoints are always listed");
    assert_eq!(shown, 26);
    // database endpoints do not use up the budget
    let mut shown = 0;
    event_out(&json!({"t": "endpoint", "host": "db.example.internal", "port": 5432, "db": "Redis", "pq": true}), &PLAIN, &mut shown);
    assert_eq!(shown, 0);
}

#[test]
fn repo_done_lines_say_clean_or_count_findings() {
    let repo = |f: u64, files: u64, assets: u64| lines(json!({"t": "repo", "status": "done", "target": "/home/dev/code/app/", "findings": f, "files": files, "assets": assets})).remove(0);
    let head = format!("  Repo        {}", pad("code/app", 34));
    assert_eq!(repo(0, 10, 2), format!("{head}10 files · 2 crypto assets · clean"));
    assert_eq!(repo(1, 1, 1), format!("{head}1 file · 1 crypto asset · 1 finding"));
    assert_eq!(repo(3, 0, 0), format!("{head}0 files · 0 crypto assets · 3 findings"));
    assert_eq!(out(json!({"t": "repo", "status": "start", "target": "/work/app"})), None, "only finished repositories print");
}

#[test]
fn short_path_keeps_the_last_two_parts_of_absolute_paths() {
    assert_eq!(short_path("/home/dev/code/app/"), "code/app");
    assert_eq!(short_path("/app"), "/app");
    assert_eq!(short_path("/"), "");
    assert_eq!(short_path("relative/dir/app"), "relative/dir/app");
    assert_eq!(short_path("https://example.com/repo.git"), "https://example.com/repo.git");
}

#[test]
fn image_done_lines_give_the_verdict_os_and_library() {
    let img = |capable: Value, extra: Value| { let mut v = json!({"t": "image", "status": "done", "target": "nginx:1.25", "os": "Debian GNU/Linux 12 (bookworm)", "lib": "openssl 3.0.15", "capable": capable, "theia": "ok"});
                                               for (k, x) in extra.as_object().unwrap() { v[k] = x.clone(); } lines(v) };
    let head = format!("  Image       {}", pad("nginx:1.25", 34));
    assert_eq!(img(json!(false), json!({})), [format!("{head}✗ cannot do post-quantum  Debian 12 (bookworm) · openssl 3.0.15")]);
    assert_eq!(img(json!(true), json!({"lib": "openssl 3.5.1"})), [format!("{head}✓ post-quantum capable  Debian 12 (bookworm) · openssl 3.5.1")]);
    assert_eq!(img(Value::Null, json!({"lib": "", "os": "Alpine Linux v3.20"})), [format!("{head}check the runtime  Alpine Linux v3.20 · no system TLS library")]);
    assert_eq!(img(json!(true), json!({"theia": "failed: not installed"})).len(), 2);
    assert_eq!(img(json!(true), json!({"theia": "failed: not installed"}))[1], "              cbomkit-theia: failed: not installed");
    assert_eq!(img(json!(true), json!({"error": "manifest unknown"})), [format!("{head}! not read: manifest unknown")]);
    assert_eq!(out(json!({"t": "image", "status": "start", "target": "nginx:1.25"})), None);
}

#[test]
fn only_the_ranking_stage_changes_the_spinner() {
    assert_eq!(out(json!({"t": "stage", "id": "rank", "status": "start"})), Some(Shown::Status("Merging findings and ranking locks".into())));
    assert_eq!(out(json!({"t": "stage", "id": "rank", "status": "done"})), None);
    assert_eq!(out(json!({"t": "stage", "id": "repos", "status": "start"})), None);
    for t in ["plan", "engine", "done", "_end", "unknown", ""] { assert_eq!(out(json!({"t": t})), None, "{t}"); }
    assert_eq!(out(json!("not an object")), None);
    assert_eq!(out(Value::Null), None);
}

#[test]
fn coloured_event_lines_differ_from_plain_ones_only_by_escape_codes() {
    let events = [
        json!({"t": "hosts", "count": 2, "candidates": 9}),
        json!({"t": "endpoint", "host": "db.example.internal", "port": 6379, "db": "Redis", "plaintext": true}),
        json!({"t": "endpoint", "host": "api.example.com", "kx": "X25519", "pq": false}),
        json!({"t": "repo", "status": "done", "target": "/a/b/c", "findings": 2}),
        json!({"t": "image", "status": "done", "target": "redis:7", "capable": true, "theia": "failed: x"}),
    ];
    for e in events {
        let (Some(Shown::Lines(c)), Some(Shown::Lines(p))) = (event_out(&e, &COLOR, &mut 0), event_out(&e, &PLAIN, &mut 0)) else { panic!("{e}") };
        assert!(c.iter().any(|l| l.contains('\x1b')));
        assert!(p.iter().all(|l| !l.contains('\x1b')));
        assert_eq!(c.iter().map(|l| strip_ansi(l)).collect::<Vec<_>>(), p);
    }
}

fn any_json() -> impl Strategy<Value = Value> {
    prop_oneof![Just(Value::Null), any::<bool>().prop_map(Value::from), any::<u64>().prop_map(Value::from), any::<i64>().prop_map(Value::from),
                any::<f64>().prop_map(|f| serde_json::Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null)), any::<String>().prop_map(Value::from)]
}

proptest! {
    #[test]
    fn events_with_any_field_values_never_panic_and_plain_output_has_no_escape_codes(
        t in prop::sample::select(vec!["now", "hosts", "endpoint", "repo", "image", "stage", "plan", "engine", "done", "x"]),
        fields in prop::collection::btree_map(prop::sample::select(vec!["text", "sub", "count", "candidates", "db", "error", "plaintext", "pq", "kx", "host", "port",
                                                                         "provider", "status", "findings", "target", "files", "assets", "capable", "os", "lib", "theia", "id"]), any_json(), 0..12),
        status in prop::sample::select(vec!["done", "start"]),
    ) {
        let mut v = json!({"t": t, "status": status});
        for (k, x) in fields { v[k] = x; }
        let mut shown = 0;
        if let Some(Shown::Lines(ls)) = event_out(&v, &PLAIN, &mut shown) { prop_assert!(ls.iter().all(|l| !l.contains('\x1b'))); }
        let _ = event_out(&v, &COLOR, &mut shown);
    }
}

#[test]
fn summary_of_a_report_built_by_the_scanner_matches_its_counts_and_top_lock() {
    let mut api = Endpoint::new("api.example.com", 443, "TLS 1.3");
    api.kx = "X25519".into();
    let mut www = Endpoint::new("www.example.com", 443, "TLS 1.3");
    www.kx = "X25519MLKEM768".into();
    www.pq = true;
    let r = crate::build_report("example.com", "check", vec![api, www], vec![], vec![], vec![], Some(30.0));
    let s = summary_text(&r, "rot8-out", &PLAIN);
    assert!(s.starts_with("\n  2 findings  →  2 locks after merging duplicates    readiness 65/100\n\n"), "{s:?}");
    assert!(s.contains(&format!("\n  Rotate now      1  {}\n", "█".repeat(40))));
    assert!(s.contains(&format!("\n  Safe            1  {}\n", "█".repeat(40))));
    assert!(s.contains(&format!("  Top  Rotate now {:<34} {:<26} config change\n", "api.example.com", "X25519")), "{s}");
    assert!(!s.contains("www.example.com"), "safe locks are not in the top list");
}
