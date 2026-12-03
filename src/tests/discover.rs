//! Tests for `discover` (a child module of it, so private items are reachable via `super::`).
//! Everything here is pure: no DNS, no HTTP. Network answers are fed in as crafted bytes.
use super::*;
use proptest::prelude::*;
use std::net::Ipv4Addr;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn set(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn resolved(name: &str, srcs: &[&str], ips: &[&str], cname: Option<&str>) -> Resolved {
    (name.to_string(), set(srcs), ips.iter().map(|i| ip(i)).collect(), cname.map(String::from))
}

fn names_of(hosts: &[HostInfo]) -> Vec<&str> {
    hosts.iter().map(|h| h.name.as_str()).collect()
}

const CLOUDFLARE: Option<(&str, bool)> = Some(("Cloudflare", false));

fn prov(cname: Option<&str>, ips: &[&str]) -> Option<(String, bool)> {
    provider(cname, &ips.iter().map(|i| ip(i)).collect::<Vec<_>>())
}

fn owned(p: Option<(&str, bool)>) -> Option<(String, bool)> {
    p.map(|(n, m)| (n.to_string(), m))
}

// ---------------------------------------------------------------- clean

#[test]
fn clean_strips_scheme_path_query_fragment_and_port() {
    for (input, want) in [
        ("https://Example.com/path?q=1", "example.com"),
        ("http://example.com", "example.com"),
        ("HTTPS://EXAMPLE.COM/", "example.com"),
        ("Http://Example.Org/Index.html", "example.org"),
        ("example.com:8443", "example.com"),
        ("https://api.example.com:443/v1/users", "api.example.com"),
        ("example.com?utm_source=x", "example.com"),
        ("example.com#top", "example.com"),
        ("sub.example.org/a/b/c", "sub.example.org"),
        ("https://https://example.com", "example.com"),
    ] {
        assert_eq!(clean(input), want, "clean({input:?})");
        assert!(valid_domain(&clean(input)), "{input:?} should clean to a valid domain");
    }
}

#[test]
fn clean_trims_whitespace_and_trailing_dots() {
    for input in ["  example.com  ", "\texample.com\n", "example.com.", "example.com...", "https://example.com./", " EXAMPLE.com. "] {
        assert_eq!(clean(input), "example.com", "clean({input:?})");
    }
}

#[test]
fn clean_of_empty_or_blank_input_is_empty() {
    for input in ["", "   ", "\n\t", "https://", "http:///path", "/", "?q=1", "#x", ":443"] {
        assert_eq!(clean(input), "", "clean({input:?})");
        assert!(!valid_domain(&clean(input)));
    }
}

#[test]
fn clean_keeps_punycode_and_leaves_odd_inputs_for_valid_domain_to_reject() {
    assert_eq!(clean("https://XN--BCHER-KVA.Example/"), "xn--bcher-kva.example");
    assert!(valid_domain("xn--bcher-kva.example"));
    for (input, cleaned) in [
        ("192.0.2.10", "192.0.2.10"),
        ("https://192.0.2.10:8443/admin", "192.0.2.10"),
        ("[2001:db8::1]:443", "[2001"),
        ("*.example.com", "*.example.com"),
        ("user@example.com", "user@example.com"),
        ("ftp://example.com", "ftp"),
        ("exa mple.com", "exa mple.com"),
        ("Bücher.example", "bücher.example"),
    ] {
        assert_eq!(clean(input), cleaned, "clean({input:?})");
        assert!(!valid_domain(&clean(input)), "{input:?} must not pass as a domain");
    }
}

// ---------------------------------------------------------------- valid_domain

#[test]
fn valid_domain_accepts_ordinary_hostnames() {
    for d in ["example.com", "api.example.com", "a.b", "a-b.example.org", "xn--bcher-kva.example", "0.example.com", "123.example.com",
        "EXAMPLE.COM", "example.com.", "deep.sub.domain.example.internal", "host.test", "example.co2"] {
        assert!(valid_domain(d), "{d:?} should be valid");
    }
}

#[test]
fn valid_domain_rejects_names_without_a_dot_or_with_empty_labels() {
    for d in ["", ".", "..", "localhost", "com", "example..com", ".example.com", "a.b..c"] {
        assert!(!valid_domain(d), "{d:?} should be rejected");
    }
}

#[test]
fn valid_domain_rejects_labels_starting_or_ending_with_a_hyphen() {
    for d in ["-bad.example.com", "bad-.example.com", "example.-com", "example.com-", "-.example.com"] {
        assert!(!valid_domain(d), "{d:?} should be rejected");
    }
    assert!(valid_domain("b--d.example.com"), "inner hyphens are fine");
}

#[test]
fn valid_domain_rejects_underscores_spaces_and_other_characters() {
    for d in ["_dmarc.example.com", "exa_mple.com", "exa mple.com", "example.com/path", "example.com:443", "*.example.com",
        "bücher.example", "user@example.com", "example.com\n", "exa\tmple.com", "<script>.example.com", "example.com?x"] {
        assert!(!valid_domain(d), "{d:?} should be rejected");
    }
}

#[test]
fn valid_domain_allows_labels_up_to_63_characters() {
    let ok = format!("{}.example.com", "a".repeat(63));
    let long = format!("{}.example.com", "a".repeat(64));
    assert!(valid_domain(&ok));
    assert!(!valid_domain(&long));
}

#[test]
fn valid_domain_allows_names_up_to_253_characters() {
    let max = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61));
    assert_eq!(max.len(), 253);
    assert!(valid_domain(&max));
    assert!(valid_domain(&format!("{max}.")), "a trailing dot does not count");
    let over = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(62));
    assert_eq!(over.len(), 254);
    assert!(!valid_domain(&over));
}

#[test]
fn valid_domain_rejects_ip_addresses() {
    // regression: dotted IPv4 addresses passed as domains, so the public /check page fetched
    // https://<address>/ for anyone who asked (internal addresses included)
    for d in ["192.0.2.10", "127.0.0.1", "10.0.0.1", "169.254.169.254", "0.0.0.0", "1.2.3.4.", "example.123"] {
        assert!(!valid_domain(d), "{d:?} should be rejected");
        assert!(!valid_domain(&clean(&format!("https://{d}/"))), "{d:?} as a URL should be rejected");
    }
    assert!(valid_domain("example.1a"), "a top-level domain with letters is fine");
}

proptest! {
    #[test]
    fn clean_and_valid_domain_never_panic(s in any::<String>()) {
        let c = clean(&s);
        let _ = valid_domain(&c);
        let _ = valid_domain(&s);
    }

    #[test]
    fn a_clean_output_that_validates_is_a_bare_lowercase_hostname(s in "[ a-zA-Z0-9.:/?#@_*-]{0,40}") {
        let c = clean(&s);
        if valid_domain(&c) {
            prop_assert_eq!(&c, &c.to_ascii_lowercase());
            prop_assert!(!c.contains("://") && !c.contains(['/', ':', '?', '#', '@', ' ', '*', '_']), "{:?}", c);
            prop_assert!(!c.ends_with('.') && !c.starts_with('.'));
            prop_assert_eq!(clean(&c), c.clone(), "clean is idempotent on valid output");
        }
    }

    #[test]
    fn clean_recovers_the_host_from_url_shaped_input(
        ws in " {0,2}",
        scheme in prop_oneof![Just(""), Just("http://"), Just("https://"), Just("HTTPS://")],
        labels in proptest::collection::vec("[a-zA-Z0-9]([a-zA-Z0-9-]{0,8}[a-zA-Z0-9])?", 1..4),
        tld in "[a-zA-Z]{2,6}",
        dot in any::<bool>(),
        port in proptest::option::of(1u16..),
        path in "(/[a-zA-Z0-9._-]{0,8}){0,3}",
        query in "(\\?[a-z0-9=&]{0,10})?",
        frag in "(#[a-z0-9]{0,6})?",
    ) {
        let host = format!("{}.{tld}", labels.join("."));
        let input = format!("{ws}{scheme}{host}{}{}{path}{query}{frag}{ws}", if dot { "." } else { "" }, port.map(|p| format!(":{p}")).unwrap_or_default());
        let c = clean(&input);
        prop_assert_eq!(&c, &host.to_lowercase());
        prop_assert!(valid_domain(&c));
    }
}

// ---------------------------------------------------------------- staying inside the domain

#[test]
fn only_names_inside_the_target_domain_are_under_it() {
    for n in ["example.com", "www.example.com", "a.b.c.example.com"] {
        assert!(under(n, "example.com"), "{n} is under example.com");
    }
    for n in ["notexample.com", "evil-example.com", "example.com.evil.test", "example.org", "api.example.org", "com", "",
        "bad_name.example.com", "a..example.com", "*.example.com", "user@example.com"] {
        assert!(!under(n, "example.com"), "{n:?} is not under example.com");
    }
}

#[test]
fn candidates_always_hold_the_domain_www_and_every_common_name() {
    let c = candidates("example.com", &[], &[]);
    let common: Vec<&str> = COMMON.split_whitespace().collect();
    assert_eq!(common.len(), 306, "the common-name list changed size");
    assert_eq!(c.len(), 1 + common.len(), "the domain plus one name per common label (www is one of them)");
    assert_eq!(c["example.com"], set(&["domain"]));
    assert_eq!(c["www.example.com"], set(&["domain", "DNS name check"]));
    assert_eq!(c["api.example.com"], set(&["DNS name check"]));
    for l in common {
        assert!(c.contains_key(&format!("{l}.example.com")), "{l}.example.com is missing: an invalid common label?");
    }
}

#[test]
fn candidates_drop_names_outside_the_domain_from_every_source() {
    let outside = strings(&["other.test", "example.com.evil.test", "evil-example.com", "notexample.com", "api.example.org", "example.net"]);
    let extra = strings(&["partner.example.net", "billing-portal.example.com"]);
    let c = candidates("example.com", &extra, &[("certificate logs", outside.as_slice()), ("passive DNS", outside.as_slice()), ("website links", outside.as_slice())]);
    assert_eq!(c.len(), 1 + 306 + 1, "only billing-portal.example.com is new");
    assert_eq!(c["billing-portal.example.com"], set(&["you"]));
    assert!(c.keys().all(|k| k == "example.com" || k.ends_with(".example.com")), "{:?}", c.keys().filter(|k| !k.ends_with(".example.com")).collect::<Vec<_>>());
}

#[test]
fn candidates_drop_wildcards_without_inventing_names() {
    let ct = strings(&["*.example.com", "*.payments-eu.example.com", "*.EXAMPLE.COM", "* .example.com"]);
    let c = candidates("example.com", &[], &[("certificate logs", ct.as_slice())]);
    assert!(c.keys().all(|k| !k.contains('*')));
    assert!(!c.contains_key("payments-eu.example.com"), "the name under a wildcard is not guessed");
    assert_eq!(c["example.com"], set(&["domain"]), "a wildcard does not count as seeing the domain itself");
    assert_eq!(c.len(), 307);
}

#[test]
fn candidates_normalise_and_merge_duplicates_across_sources() {
    let ct = strings(&["Shop-EU.Example.com.", "  shop-eu.example.com\t", "shop-eu.example.com"]);
    let pdns = strings(&["SHOP-EU.EXAMPLE.COM"]);
    let links = strings(&["shop-eu.example.com"]);
    let extra = strings(&[" Shop-EU.example.com. "]);
    let c = candidates("example.com", &extra, &[("certificate logs", ct.as_slice()), ("passive DNS", pdns.as_slice()), ("website links", links.as_slice())]);
    assert_eq!(c["shop-eu.example.com"], set(&["certificate logs", "passive DNS", "website links", "you"]));
    assert_eq!(c.len(), 308);
    let ws = strings(&["WWW.example.com."]);
    let c = candidates("example.com", &[], &[("passive DNS", ws.as_slice())]);
    assert_eq!(c["www.example.com"], set(&["domain", "DNS name check", "passive DNS"]));
}

#[test]
fn candidates_reject_malformed_names() {
    let junk = strings(&["", " ", ".", "bad_name.example.com", "-x.example.com", "x-.example.com", "a..example.com", "admin@example.com",
        "exa mple.example.com", "ünï.example.com", &format!("{}.example.com", "a".repeat(64)), "example.com/path", "https://login.example.com"]);
    let c = candidates("example.com", &junk, &[("certificate logs", junk.as_slice())]);
    assert_eq!(c.len(), 307, "none of the malformed names were kept: {:?}", c.keys().filter(|k| !COMMON.split_whitespace().any(|l| **k == format!("{l}.example.com")) && *k != "example.com").collect::<Vec<_>>());
}

#[test]
fn candidates_do_not_depend_on_source_order() {
    let a = strings(&["zeta.example.com", "alpha.example.com", "mid.example.com"]);
    let b = strings(&["mid.example.com", "omega.example.com"]);
    let one = candidates("example.com", &[], &[("certificate logs", a.as_slice()), ("passive DNS", b.as_slice())]);
    let two = candidates("example.com", &[], &[("passive DNS", b.as_slice()), ("certificate logs", a.as_slice())]);
    assert_eq!(one, two);
    let keys: Vec<&String> = one.keys().collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "candidates come out in name order");
    assert_eq!(one["mid.example.com"], set(&["certificate logs", "passive DNS"]));
}

proptest! {
    #[test]
    fn candidates_only_ever_hold_valid_lowercase_names_under_the_domain(
        names in proptest::collection::vec(prop_oneof!["\\PC{0,24}", "[a-zA-Z0-9*_ .-]{0,16}\\.(example|EXAMPLE|exampl)\\.(com|COM|org)\\.?"], 0..24),
    ) {
        let c = candidates("example.com", &names, &[("certificate logs", names.as_slice())]);
        for (k, srcs) in &c {
            prop_assert!(valid_domain(k), "{:?}", k);
            prop_assert_eq!(k, &k.to_lowercase());
            prop_assert!(k == "example.com" || k.ends_with(".example.com"), "{:?}", k);
            prop_assert!(!srcs.is_empty());
        }
    }
}

// ---------------------------------------------------------------- certificate logs and passive DNS answers

#[test]
fn crtsh_rows_yield_every_line_of_name_value() {
    let body = br#"[
        {"issuer_name": "C=US, O=Example CA", "name_value": "example.com\nwww.example.com"},
        {"name_value": "*.example.com"},
        {"name_value": " API.Example.com \n\nstatus.example.com"},
        {"common_name": "no-name-value.example.com"},
        {"name_value": 42},
        {"name_value": null}
    ]"#;
    assert_eq!(crtsh_names(body), strings(&["example.com", "www.example.com", "*.example.com", "api.example.com", "", "status.example.com"]));
}

#[test]
fn crtsh_answers_that_are_not_a_json_array_give_no_names() {
    for body in [&b""[..], b"not json", b"null", b"{}", br#"{"name_value": "a.example.com"}"#, br#"[{"name_value": "a.example.com"}"#,
        b"<html><body>502 Bad Gateway</body></html>", b"[1, 2, 3]", b"\xff\xfe"] {
        let names = crtsh_names(body);
        assert!(names.is_empty(), "{:?} gave {names:?}", String::from_utf8_lossy(body));
    }
}

#[test]
fn certspotter_issuances_yield_their_dns_names() {
    let body = br#"[
        {"id": "1", "dns_names": ["example.com", "WWW.example.com"]},
        {"id": "2", "dns_names": ["*.example.com", 7, null, "Mail.Example.com"]},
        {"id": "3"},
        {"id": "4", "dns_names": "not-a-list.example.com"}
    ]"#;
    assert_eq!(certspotter_names(body), strings(&["example.com", "www.example.com", "*.example.com", "mail.example.com"]));
}

#[test]
fn certspotter_errors_and_malformed_json_give_no_names() {
    for body in [&b""[..], br#"{"code": "rate_limited", "message": "slow down"}"#, b"[{\"dns_names\": [\"a.example.com\"", b"garbage"] {
        assert!(certspotter_names(body).is_empty(), "{:?}", String::from_utf8_lossy(body));
    }
}

#[test]
fn otx_passive_dns_yields_hostnames() {
    let body = br#"{"passive_dns": [
        {"hostname": "Mail.example.com", "address": "192.0.2.1", "record_type": "A"},
        {"hostname": "vpn.example.com"},
        {"address": "192.0.2.9"},
        {"hostname": 5}
    ], "count": 4}"#;
    assert_eq!(otx_names(body), strings(&["mail.example.com", "vpn.example.com"]));
}

#[test]
fn otx_errors_and_malformed_json_give_no_names() {
    for body in [&b""[..], br#"{"passive_dns": null}"#, br#"{"passive_dns": {"hostname": "a.example.com"}}"#, br#"{"detail": "rate limited"}"#,
        b"[]", b"{\"passive_dns\": [", b"<html></html>"] {
        assert!(otx_names(body).is_empty(), "{:?}", String::from_utf8_lossy(body));
    }
}

#[test]
fn source_answers_feed_candidates_with_their_labels() {
    let ct = crtsh_names(br#"[{"name_value": "*.example.com\nvault-eu.example.com\nexample.org"}]"#);
    let pdns = otx_names(br#"{"passive_dns": [{"hostname": "vault-eu.example.com"}, {"hostname": "cdn.other.test"}]}"#);
    let c = candidates("example.com", &[], &[("certificate logs", ct.as_slice()), ("passive DNS", pdns.as_slice())]);
    assert_eq!(c["vault-eu.example.com"], set(&["certificate logs", "passive DNS"]));
    assert_eq!(c.len(), 308);
}

proptest! {
    #[test]
    fn source_parsers_never_panic(body in proptest::collection::vec(any::<u8>(), 0..200), s in "\\PC{0,80}") {
        let _ = (crtsh_names(&body), certspotter_names(&body), otx_names(&body));
        let wrapped = format!(r#"[{{"name_value": {0}, "dns_names": [{0}]}}]"#, serde_json::to_string(&s).unwrap());
        prop_assert_eq!(crtsh_names(wrapped.as_bytes()), vec![s.trim().to_lowercase()]);
        prop_assert_eq!(certspotter_names(wrapped.as_bytes()), vec![s.to_lowercase()]);
    }
}

// ---------------------------------------------------------------- the site's own links

#[test]
fn names_in_html_are_found_case_insensitively_and_lowercased() {
    let re = host_regex("example.com");
    let html = r#"<a href="https://Shop.Example.com/cart">Shop</a>
        <img src="//cdn.example.com/a.png"> <link href="https://notexample.com/x.css">
        <a href="https://example.com.evil.test/">x</a> mail: info@example.com
        <script>fetch("https://API.EXAMPLE.COM/v1")</script>"#;
    assert_eq!(names_in(&re, html), strings(&["shop.example.com", "cdn.example.com", "api.example.com"]));
}

#[test]
fn names_in_a_csp_header_are_found() {
    let re = host_regex("example.com");
    let csp = "default-src 'self'; script-src https://js.example.com *.example.com https://cdn.other.test; connect-src wss://ws.Example.com:8443 api.example.com; report-uri https://csp.example.org/r";
    assert_eq!(names_in(&re, csp), strings(&["js.example.com", "ws.example.com", "api.example.com"]));
}

#[test]
fn host_regex_treats_the_domain_literally() {
    let re = host_regex("example.com");
    assert!(names_in(&re, "api.examplexcom api-example.com apiexample.com").is_empty(), "the dot in the domain is not a wildcard");
    let re = host_regex("ex+ample.com");
    assert_eq!(names_in(&re, "a.ex+ample.com a.exxample.com"), strings(&["a.ex+ample.com"]));
}

#[test]
fn script_urls_resolve_relative_sources_and_keep_only_the_domain() {
    let page = reqwest::Url::parse("https://www.example.com/shop/").unwrap();
    let body = r#"<script src="/static/app.js"></script>
        <script type="module" src='js/main.js'></script>
        <SCRIPT SRC="//cdn.example.com/lib.js"></SCRIPT>
        <script src="https://cdn.other.test/x.js"></script>
        <script src="https://example.com.evil.test/y.js"></script>
        <script src="javascript:alert(1)"></script>"#;
    let got: Vec<String> = script_urls(&page, body, "example.com").iter().map(|u| u.to_string()).collect();
    assert_eq!(got, strings(&["https://www.example.com/static/app.js", "https://www.example.com/shop/js/main.js", "https://cdn.example.com/lib.js"]));
}

#[test]
fn script_urls_only_look_at_the_first_six_script_tags() {
    let page = reqwest::Url::parse("https://example.com/").unwrap();
    let off: String = (0..6).map(|i| format!(r#"<script src="https://cdn{i}.other.test/a.js"></script>"#)).collect();
    let body = format!(r#"{off}<script src="/late.js"></script>"#);
    assert!(script_urls(&page, &body, "example.com").is_empty(), "the seventh script is never followed");
    let on: String = (0..9).map(|i| format!(r#"<script src="/s{i}.js"></script>"#)).collect();
    let got = script_urls(&page, &on, "example.com");
    assert_eq!(got.len(), 6);
    assert_eq!(got[5].as_str(), "https://example.com/s5.js");
}

#[test]
fn script_urls_ignore_inline_scripts_and_off_domain_pages() {
    let page = reqwest::Url::parse("https://example.com/").unwrap();
    assert!(script_urls(&page, r#"<script>var s = "https://api.example.com/x.js"</script>"#, "example.com").is_empty());
    let moved = reqwest::Url::parse("https://landing.other.test/").unwrap();
    assert!(script_urls(&moved, r#"<script src="/app.js"></script>"#, "example.com").is_empty(), "a redirect off the domain is not followed");
}

proptest! {
    #[test]
    fn followed_scripts_always_stay_on_the_domain(srcs in proptest::collection::vec("[a-zA-Z0-9:/._?#@%-]{0,30}", 0..10)) {
        let page = reqwest::Url::parse("https://www.example.com/a/").unwrap();
        let body: String = srcs.iter().map(|s| format!(r#"<script src="{s}"></script>"#)).collect();
        let got = script_urls(&page, &body, "example.com");
        prop_assert!(got.len() <= 6);
        for u in got {
            prop_assert!(u.host_str().is_some_and(|h| under(h, "example.com")), "{}", u);
        }
    }
}

// ---------------------------------------------------------------- hosting providers

#[test]
fn every_provider_in_the_table_is_recognised_from_a_cname() {
    for (suffix, name, managed) in PROVIDERS {
        let cname = if suffix.starts_with('.') { format!("customer-1{suffix}") } else { suffix.to_string() };
        let want = Some((name.to_string(), *managed));
        assert_eq!(provider(Some(&cname), &[]), want, "{cname}");
        assert_eq!(provider(Some(&format!("{}.", cname.to_uppercase())), &[]), want, "{cname} in capitals with a trailing dot");
        assert_eq!(provider(Some(suffix.trim_start_matches('.')), &[]), want, "the bare suffix {suffix}");
    }
}

#[test]
fn provider_spot_checks_name_and_platform_managed_flag() {
    for (cname, want) in [
        ("d111111abcdef8.cloudfront.net.", ("AWS CloudFront", false)),
        ("my-lb-1234.us-east-1.elb.amazonaws.com", ("AWS load balancer", false)),
        ("bucket.s3.amazonaws.com", ("AWS", false)),
        ("example-app.azurewebsites.net", ("Azure App Service", true)),
        ("example.azurefd.net", ("Azure Front Door", false)),
        ("example.blob.core.windows.net", ("Azure Storage", true)),
        ("ghs.googlehosted.com", ("Google", true)),
        ("c.storage.googleapis.com", ("Google Cloud Storage", true)),
        ("example-abc123-uc.a.run.app", ("Google Cloud Run", true)),
        ("cname.vercel-dns.com.", ("Vercel", true)),
        ("example.netlify.app", ("Netlify", true)),
        ("example.github.io", ("GitHub Pages", true)),
        ("example.herokudns.com", ("Heroku", true)),
        ("example.global.fastly.net", ("Fastly", false)),
        ("example.edgekey.net", ("Akamai", false)),
        ("example.com.cdn.cloudflare.net", ("Cloudflare", false)),
        ("shops.myshopify.com", ("Shopify", true)),
        ("proxy-ssl.webflow.com", ("Webflow", true)),
        ("example-com.mail.protection.outlook.com", ("Microsoft 365", true)),
        ("ASPMX.L.GOOGLE.COM.", ("Google Workspace", true)),
        ("alt1.aspmx.l.google.com", ("Google Workspace", true)),
        ("mx.zoho.in", ("Zoho", true)),
        ("eu-smtp-inbound-1.mimecast.com", ("Mimecast", true)),
        ("mx0a-001.pphosted.com", ("Proofpoint", true)),
    ] {
        assert_eq!(provider(Some(cname), &[]), owned(Some(want)), "{cname}");
    }
}

#[test]
fn provider_does_not_match_lookalike_names() {
    for cname in ["evilcloudfront.net", "cloudfront.net.evil.test", "github.io.example.com", "notnetlify.app", "example.com", "vercel.app.example.org", ""] {
        assert_eq!(prov(Some(cname), &[]), None, "{cname:?}");
    }
}

#[test]
fn unknown_cnames_fall_back_to_cloudflare_address_ranges() {
    assert_eq!(prov(Some("edge.example.net"), &["104.16.0.1"]), owned(CLOUDFLARE));
    assert_eq!(prov(None, &["192.0.2.1", "172.67.1.1"]), owned(CLOUDFLARE), "one Cloudflare address is enough");
    assert_eq!(prov(Some("edge.example.net"), &["192.0.2.1"]), None);
    assert_eq!(prov(None, &[]), None);
}

#[test]
fn a_known_cname_wins_over_cloudflare_addresses() {
    assert_eq!(prov(Some("example.netlify.app"), &["104.16.0.1"]), owned(Some(("Netlify", true))));
}

fn first_last(cidr: &str) -> (u32, u32) {
    let (net, bits) = cidr.split_once('/').unwrap();
    let n = u32::from(net.parse::<Ipv4Addr>().unwrap());
    let mask = if bits == "0" { 0 } else { u32::MAX << (32 - bits.parse::<u32>().unwrap()) };
    (n & mask, (n & mask) | !mask)
}

#[test]
fn each_cloudflare_range_includes_its_first_and_last_address_and_not_its_neighbours() {
    assert_eq!(CF_RANGES.len(), 15);
    for r in CF_RANGES {
        let (first, last) = first_last(r);
        for inside in [first, last, first + (last - first) / 2] {
            let a = IpAddr::V4(Ipv4Addr::from(inside));
            assert!(in_cidr(&a, r), "{a} in {r}");
            assert_eq!(provider(None, &[a]), owned(CLOUDFLARE), "{a}");
        }
        for outside in [first - 1, last + 1] {
            let a = IpAddr::V4(Ipv4Addr::from(outside));
            assert!(!in_cidr(&a, r), "{a} not in {r}");
        }
    }
}

#[test]
fn addresses_just_outside_cloudflare_are_not_cloudflare() {
    // 104.16.0.0/13 and 104.24.0.0/14 touch, so 104.24.0.0 is inside; the outer edges are not
    assert_eq!(prov(None, &["104.23.255.255"]), owned(CLOUDFLARE));
    assert_eq!(prov(None, &["104.24.0.0"]), owned(CLOUDFLARE));
    for a in ["173.245.47.255", "173.245.64.0", "103.21.243.255", "103.21.248.0", "104.15.255.255", "104.28.0.0", "162.157.255.255",
        "162.160.0.0", "131.0.71.255", "131.0.76.0", "198.41.127.255", "198.42.0.0", "172.63.255.255", "172.72.0.0", "192.0.2.1", "0.0.0.0", "255.255.255.255"] {
        assert_eq!(prov(None, &[a]), None, "{a}");
    }
}

#[test]
fn in_cidr_handles_whole_and_single_address_ranges_and_never_mixes_families() {
    assert!(in_cidr(&ip("203.0.113.9"), "0.0.0.0/0"));
    assert!(in_cidr(&ip("192.0.2.10"), "192.0.2.10/32"));
    assert!(!in_cidr(&ip("192.0.2.11"), "192.0.2.10/32"));
    assert!(!in_cidr(&ip("2606:4700::6810:1"), "104.16.0.0/13"));
    assert!(!in_cidr(&ip("::ffff:104.16.0.1"), "104.16.0.0/13"));
    assert!(!in_cidr(&ip("104.16.0.1"), "2606:4700::/32"));
}

// ---------------------------------------------------------------- hosts, mail and wildcard DNS

#[test]
fn a_resolved_host_takes_its_provider_from_its_cname() {
    let h = HostInfo::new("www.example.com".into(), vec![ip("192.0.2.5")], Some("example.netlify.app.".into()), strings(&["domain"]));
    assert_eq!(h.provider, owned(Some(("Netlify", true))));
    assert_eq!(h.cname.as_deref(), Some("example.netlify.app."));
    let h = HostInfo::new("api.example.com".into(), vec![ip("172.64.0.0")], None, vec![]);
    assert_eq!(h.provider, owned(CLOUDFLARE));
}

#[test]
fn mx_exchanges_become_mail_hosts_with_their_provider() {
    let h = mx_host("Example-com.mail.protection.outlook.com.").unwrap();
    assert_eq!(h.name, "example-com.mail.protection.outlook.com");
    assert_eq!(h.provider, owned(Some(("Microsoft 365", true))));
    assert_eq!(h.found_by, strings(&["MX record"]));
    assert!(h.ips.is_empty() && h.cname.is_none());
    let own = mx_host("mail.example.com.").unwrap();
    assert_eq!((own.name.as_str(), own.provider), ("mail.example.com", None));
}

#[test]
fn a_null_mx_record_is_not_a_mail_host() {
    assert!(mx_host(".").is_none(), "RFC 7505: the domain takes no mail");
    assert!(mx_host("").is_none());
}

#[test]
fn without_wildcard_dns_every_resolved_name_is_kept() {
    let input = vec![
        resolved("example.com", &["domain"], &["192.0.2.1"], None),
        resolved("api.example.com", &["DNS name check"], &["192.0.2.2"], None),
        resolved("cdn.example.com", &["DNS name check"], &["192.0.2.3"], Some("example.cdn.cloudflare.net.")),
    ];
    let (hosts, per) = assemble("example.com", input, &BTreeSet::new());
    assert_eq!(names_of(&hosts), ["example.com", "api.example.com", "cdn.example.com"]);
    assert_eq!(hosts[2].provider, owned(Some(("Cloudflare", false))));
    assert_eq!(per, BTreeMap::from([("DNS name check".to_string(), 2), ("domain".to_string(), 1)]));
}

#[test]
fn guessed_names_that_land_on_wildcard_addresses_are_dropped() {
    let wild: BTreeSet<IpAddr> = [ip("203.0.113.7"), ip("203.0.113.8")].into();
    let input = vec![
        resolved("random.example.com", &["DNS name check"], &["203.0.113.7"], None),
        resolved("both.example.com", &["DNS name check"], &["203.0.113.8", "203.0.113.7"], None),
        resolved("api.example.com", &["DNS name check"], &["203.0.113.7", "198.51.100.4"], None),
        resolved("shop.example.com", &["certificate logs"], &["203.0.113.7"], None),
        resolved("blog.example.com", &["DNS name check", "website links"], &["203.0.113.7"], None),
        resolved("example.com", &["domain"], &["203.0.113.7"], None),
    ];
    let (hosts, per) = assemble("example.com", input, &wild);
    let mut kept = names_of(&hosts);
    kept.sort();
    assert_eq!(kept, ["api.example.com", "blog.example.com", "example.com", "shop.example.com"]);
    assert_eq!(per, BTreeMap::from([("DNS name check".into(), 2), ("certificate logs".into(), 1), ("domain".into(), 1), ("website links".into(), 1)]));
}

#[test]
fn hosts_are_ordered_domain_and_www_first_then_by_sources_labels_length_and_name() {
    let input = vec![
        resolved("long-name.example.com", &["passive DNS"], &["192.0.2.1"], None),
        resolved("app.example.com", &["passive DNS"], &["192.0.2.1"], None),
        resolved("example.com", &["domain"], &["192.0.2.1"], None),
        resolved("zz.example.com", &["passive DNS", "certificate logs", "website links"], &["192.0.2.1"], None),
        resolved("api.example.com", &["passive DNS"], &["192.0.2.1"], None),
        resolved("a.b.example.com", &["passive DNS", "certificate logs", "website links"], &["192.0.2.1"], None),
        resolved("www.example.com", &["domain", "DNS name check"], &["192.0.2.1"], None),
    ];
    let want = ["www.example.com", "example.com", "zz.example.com", "a.b.example.com", "api.example.com", "app.example.com", "long-name.example.com"];
    let (hosts, _) = assemble("example.com", input.clone(), &BTreeSet::new());
    assert_eq!(names_of(&hosts), want);
    let mut reversed = input;
    reversed.reverse();
    let (hosts, _) = assemble("example.com", reversed, &BTreeSet::new());
    assert_eq!(names_of(&hosts), want, "the order does not depend on the order names resolved in");
    assert_eq!(hosts[0].found_by, strings(&["DNS name check", "domain"]), "sources are listed in name order");
}

// ---------------------------------------------------------------- reach: what the website may probe

/// What a visitor's domain could resolve to: names on this server, its private network, the cloud
/// metadata service, and ordinary public hosts (addresses only; nothing here is looked up).
fn hostile_resolution() -> Vec<Resolved> {
    vec![
        resolved("example.com", &["domain"], &["93.184.215.14"], None),
        resolved("www.example.com", &["domain"], &["104.16.1.1", "2606:4700::6810:101"], None),
        resolved("local.example.com", &["DNS name check"], &["127.0.0.1", "::1"], None),
        resolved("intranet.example.com", &["certificate logs"], &["10.1.2.3"], None),
        resolved("metadata.example.com", &["passive DNS"], &["169.254.169.254"], None),
        resolved("office.example.com", &["website links"], &["192.168.1.10", "172.16.0.5", "100.64.1.1"], None),
        resolved("v6.example.com", &["DNS name check"], &["fd00::5", "fe80::1", "::ffff:127.0.0.1"], None),
        resolved("mixed.example.com", &["DNS name check"], &["10.0.0.7", "8.8.8.8", "::ffff:169.254.169.254"], None),
    ]
}

#[test]
fn the_website_drops_names_that_resolve_only_to_non_public_addresses() {
    let (hosts, per, dropped) = hosts_from("example.com", hostile_resolution(), &BTreeSet::new(), Reach::PublicOnly);
    let mut kept = names_of(&hosts);
    kept.sort();
    assert_eq!(kept, ["example.com", "mixed.example.com", "www.example.com"]);
    assert_eq!(dropped, 5);
    for h in &hosts {
        assert!(h.ips.iter().all(|i| crate::reach::is_public(*i)), "{} keeps only public addresses: {:?}", h.name, h.ips);
    }
    let mixed = hosts.iter().find(|h| h.name == "mixed.example.com").unwrap();
    assert_eq!(mixed.ips, [ip("8.8.8.8")], "a name with public and private addresses keeps only the public ones");
    assert_eq!(per.get("passive DNS"), None, "a dropped host is not counted for its source");
    assert_eq!(per.get("domain"), Some(&2));
}

#[test]
fn the_cli_keeps_internal_addresses() {
    let (hosts, _, dropped) = hosts_from("example.com", hostile_resolution(), &BTreeSet::new(), Reach::Any);
    assert_eq!(hosts.len(), 8);
    assert_eq!(dropped, 0);
    let local = hosts.iter().find(|h| h.name == "local.example.com").unwrap();
    assert_eq!(local.ips, [ip("127.0.0.1"), ip("::1")]);
}

#[test]
fn vetting_happens_before_the_wildcard_check() {
    // the wildcard answer is public; a guessed name on it plus a private address is still a wildcard hit
    let wild: BTreeSet<IpAddr> = [ip("93.184.215.14")].into();
    let input = vec![
        resolved("guess.example.com", &["DNS name check"], &["93.184.215.14", "10.0.0.1"], None),
        resolved("real.example.com", &["DNS name check"], &["8.8.4.4"], None),
    ];
    let (hosts, _, dropped) = hosts_from("example.com", input, &wild, Reach::PublicOnly);
    assert_eq!(names_of(&hosts), ["real.example.com"]);
    assert_eq!(dropped, 0, "the guessed name had a public address; it is dropped as a wildcard hit, not as private");
}

#[test]
fn certificate_names_found_later_are_vetted_the_same_way() {
    let later = vec![
        resolved("api.example.com", &["certificate names"], &["127.0.0.1"], None),
        resolved("cdn.example.com", &["certificate names"], &["169.254.169.254", "151.101.1.69"], Some("example.cdn.cloudflare.net.")),
    ];
    let hosts = more_hosts(later.clone(), Reach::PublicOnly);
    assert_eq!(names_of(&hosts), ["cdn.example.com"]);
    assert_eq!(hosts[0].ips, [ip("151.101.1.69")]);
    assert_eq!(hosts[0].found_by, ["certificate names"]);
    assert_eq!(hosts[0].provider, owned(CLOUDFLARE));
    assert_eq!(names_of(&more_hosts(later, Reach::Any)), ["api.example.com", "cdn.example.com"]);
}

proptest! {
    #[test]
    fn whatever_names_resolve_to_the_website_only_keeps_public_addresses(addrs in proptest::collection::vec((any::<u32>(), any::<u128>(), any::<bool>()), 1..12)) {
        let input: Vec<Resolved> = addrs.iter().enumerate().map(|(i, (v4, v6, six))| {
            let a = if *six { IpAddr::V6((*v6).into()) } else { IpAddr::V4((*v4).into()) };
            (format!("h{i}.example.com"), set(&["certificate logs"]), vec![a], None)
        }).collect();
        let n = input.len();
        let (hosts, _, dropped) = hosts_from("example.com", input, &BTreeSet::new(), Reach::PublicOnly);
        prop_assert_eq!(hosts.len() + dropped, n);
        prop_assert!(hosts.iter().all(|h| !h.ips.is_empty() && h.ips.iter().all(|i| crate::reach::is_public(*i))));
    }
}
