//! Finds a domain's public hostnames, politely. Sources, all in parallel:
//!  - certificate logs (crt.sh, Cert Spotter) and passive DNS (AlienVault OTX): no contact with the target
//!  - about 300 common names looked up in DNS, with wildcard-DNS detection
//!  - links in the homepage, its scripts and its Content-Security-Policy (what a browser loads anyway)
//!  - MX records (mail), and later the names inside each server's certificate
//!
//! Every name must resolve before it is checked. The hosting provider is read from CNAMEs and
//! Cloudflare's published IP ranges, so platform-run hosts can be routed to "ask the vendor".
//! With `Reach::PublicOnly` (the website) only public addresses are kept, and the site's own pages
//! are fetched only from public addresses (see `crate::reach`).
use crate::reach::Reach;
use hickory_resolver::TokioResolver;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

const COMMON: &str = "www ww1 www2 api api2 app apps admin portal dashboard console panel my account accounts auth login sso id identity oauth
images img image static assets cdn media files file uploads download downloads docs doc documentation help support status blog news
mail email smtp imap pop webmail mx autodiscover autoconfig exchange owa outlook calendar
dev develop development staging stage stg qa test testing uat sandbox demo preview beta alpha canary prod production live
ai ml llm chat bot gpt model models inference infer predict vision voice agent agents copilot assistant labs lab research
data analytics metrics grafana kibana prometheus logs log monitor monitoring tracing jaeger sentry alerts
git gitlab github bitbucket ci cd jenkins build builds deploy argocd registry docker harbor artifactory nexus repo repos packages npm pypi
vpn remote gateway gw proxy edge lb ingress router firewall bastion jump ssh sftp ftp
db database mysql postgres pg redis mongo elastic search solr kafka rabbitmq queue mq
shop store pay payment payments checkout billing invoice invoices cart order orders
crm erp hr careers jobs partner partners vendor vendors client clients customer customers community forum
mobile m wap ios android web site sites home landing go link links url short
internal intranet private corp office extranet secure safe vault keys secrets kms pki ca certs
cloud aws azure gcp k8s kube cluster node nodes server servers host hosting compute gpu
s3 storage backup backups archive old legacy v1 v2 v3 new next beta2 test2 dev2 api-dev api-staging api-test
events event webinar video videos stream live2 meet meeting zoom
marketing promo campaign go2 info about contact team press
analytics2 tag tags tracking pixel ads ad
crm2 sales hubspot salesforce zendesk freshdesk intercom
notebook jupyter airflow spark databricks mlflow superset metabase
signup register onboarding welcome start get try trial free
a b c x y z one two three";

const CF_RANGES: &[&str] = &["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14",
    "172.64.0.0/13", "131.0.72.0/22"];

/// (suffix of a CNAME or MX target, provider, run by the platform: customer cannot set TLS groups)
const PROVIDERS: &[(&str, &str, bool)] = &[
    (".cloudfront.net", "AWS CloudFront", false), (".elb.amazonaws.com", "AWS load balancer", false), (".amazonaws.com", "AWS", false),
    (".azurewebsites.net", "Azure App Service", true), (".azurefd.net", "Azure Front Door", false), (".azureedge.net", "Azure CDN", false),
    (".trafficmanager.net", "Azure Traffic Manager", false), (".cloudapp.azure.com", "Azure", false), (".blob.core.windows.net", "Azure Storage", true),
    ("ghs.googlehosted.com", "Google", true), (".googlehosted.com", "Google", true), ("storage.googleapis.com", "Google Cloud Storage", true),
    (".run.app", "Google Cloud Run", true), (".appspot.com", "Google App Engine", true), (".web.app", "Firebase Hosting", true), (".firebaseapp.com", "Firebase Hosting", true),
    (".vercel-dns.com", "Vercel", true), (".vercel.app", "Vercel", true), (".netlify.app", "Netlify", true), (".netlify.com", "Netlify", true),
    (".github.io", "GitHub Pages", true), (".herokudns.com", "Heroku", true), (".herokuapp.com", "Heroku", true),
    (".fastly.net", "Fastly", false), (".fastlylb.net", "Fastly", false), (".akamaiedge.net", "Akamai", false), (".edgekey.net", "Akamai", false),
    (".edgesuite.net", "Akamai", false), (".akamai.net", "Akamai", false), (".cdn.cloudflare.net", "Cloudflare", false),
    (".myshopify.com", "Shopify", true), (".shops.myshopify.com", "Shopify", true), (".webflow.io", "Webflow", true), ("proxy-ssl.webflow.com", "Webflow", true),
    (".squarespace.com", "Squarespace", true), (".wixdns.net", "Wix", true), (".hs-sites.com", "HubSpot", true), (".hubspot.net", "HubSpot", true),
    (".zendesk.com", "Zendesk", true), (".framer.app", "Framer", true), (".framer.website", "Framer", true), (".ghost.io", "Ghost", true),
    (".mail.protection.outlook.com", "Microsoft 365", true), (".outlook.com", "Microsoft 365", true), (".office.com", "Microsoft 365", true),
    ("aspmx.l.google.com", "Google Workspace", true), (".googlemail.com", "Google Workspace", true), (".google.com", "Google Workspace", true),
    (".zoho.com", "Zoho", true), (".zoho.in", "Zoho", true), (".mimecast.com", "Mimecast", true), (".pphosted.com", "Proofpoint", true),
];

#[derive(Clone, Debug, Default)]
pub struct HostInfo {
    pub name: String,
    pub ips: Vec<IpAddr>,
    pub cname: Option<String>,
    pub provider: Option<(String, bool)>,
    pub found_by: Vec<String>,
}

impl HostInfo {
    /// A resolved host; its provider is read from its CNAME and addresses.
    fn new(name: String, ips: Vec<IpAddr>, cname: Option<String>, found_by: Vec<String>) -> Self {
        let mut h = HostInfo { name, ips, cname, provider: None, found_by };
        h.provider = provider(h.cname.as_deref(), &h.ips);
        h
    }
}

#[derive(Debug, Default)]
pub struct Discovery {
    pub hosts: Vec<HostInfo>,
    pub mx: Vec<HostInfo>,
    pub per_source: BTreeMap<String, usize>,
    pub candidates: usize,
    pub wildcard: bool,
    /// names that resolved only to addresses the reach does not allow (not checked)
    pub not_public: usize,
}

pub fn valid_domain(d: &str) -> bool {
    let d = d.trim_end_matches('.');
    // a top-level domain is never all digits (RFC 3696 section 2), which also keeps IP addresses out
    let numeric_tld = d.rsplit('.').next().is_some_and(|t| t.chars().all(|c| c.is_ascii_digit()));
    d.len() <= 253 && d.contains('.') && !numeric_tld && d.split('.').all(|l| {
        !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

pub fn clean(input: &str) -> String {
    let s = input.trim().to_lowercase();
    let s = s.trim_start_matches("https://").trim_start_matches("http://");
    s.split(['/', ':', '?', '#']).next().unwrap_or("").trim_end_matches('.').to_string()
}

fn under(n: &str, domain: &str) -> bool {
    (n == domain || n.ends_with(&format!(".{domain}"))) && valid_domain(n)
}

const USER_AGENT: &str = "Mozilla/5.0 (compatible; rot8/0.1; post-quantum readiness check)";

/// The client for the public sources (certificate logs, passive DNS): fixed public services.
fn client() -> reqwest::Client {
    reqwest::Client::builder().timeout(Duration::from_secs(20)).user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::limited(5)).build().unwrap()
}

/// Names in a crt.sh JSON answer: each row's `name_value` holds one or more names, one per line.
/// Anything that is not a JSON array of rows gives no names.
fn crtsh_names(body: &[u8]) -> Vec<String> {
    let rows: Vec<serde_json::Value> = serde_json::from_slice(body).unwrap_or_default();
    rows.iter().filter_map(|r| r.get("name_value")?.as_str()).flat_map(|v| v.split('\n').map(|s| s.trim().to_lowercase()).collect::<Vec<_>>()).collect()
}

/// Names in a Cert Spotter issuances answer (`[{"dns_names": [...]}, ...]`).
fn certspotter_names(body: &[u8]) -> Vec<String> {
    let rows: Vec<serde_json::Value> = serde_json::from_slice(body).unwrap_or_default();
    rows.iter().filter_map(|r| r.get("dns_names")?.as_array().cloned()).flatten().filter_map(|v| v.as_str().map(|s| s.to_lowercase())).collect()
}

/// Names in an AlienVault OTX passive DNS answer (`{"passive_dns": [{"hostname": ...}, ...]}`).
fn otx_names(body: &[u8]) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    v.get("passive_dns").and_then(|p| p.as_array()).map(|a| a.iter().filter_map(|x| x.get("hostname")?.as_str().map(|s| s.to_lowercase())).collect()).unwrap_or_default()
}

async fn crtsh(domain: &str) -> Vec<String> {
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json&exclude=expired");
    let Ok(r) = client().get(&url).timeout(Duration::from_secs(25)).send().await else { return vec![] };
    crtsh_names(&r.bytes().await.unwrap_or_default())
}

async fn certspotter(domain: &str) -> Vec<String> {
    let url = format!("https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names");
    let Ok(r) = client().get(&url).send().await else { return vec![] };
    certspotter_names(&r.bytes().await.unwrap_or_default())
}

async fn otx(domain: &str) -> Vec<String> {
    let url = format!("https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns");
    let Ok(r) = client().get(&url).send().await else { return vec![] };
    otx_names(&r.bytes().await.unwrap_or_default())
}

/// Matches names that end in `domain` (any case), for scanning HTML, JavaScript and CSP headers.
fn host_regex(domain: &str) -> Regex {
    Regex::new(&format!(r"(?i)\b([a-z0-9][a-z0-9.-]*\.{})\b", regex::escape(domain))).unwrap()
}

/// Every name `host_re` finds in `text`, lowercased.
fn names_in(host_re: &Regex, text: &str) -> Vec<String> {
    host_re.captures_iter(text).map(|m| m[1].to_lowercase()).collect()
}

/// The page's first six `<script src>` URLs, resolved against the page, keeping only those on `domain`.
fn script_urls(page: &reqwest::Url, body: &str, domain: &str) -> Vec<reqwest::Url> {
    let src_re = Regex::new(r#"(?i)<script[^>]+src=["']([^"']+)["']"#).unwrap();
    src_re.captures_iter(body).take(6).filter_map(|s| page.join(&s[1]).ok())
        .filter(|u| u.host_str().map(|h| under(h, domain)).unwrap_or(false)).collect()
}

/// Hostnames the site itself points to: homepage HTML, up to six of its scripts, and its CSP header.
/// Fetched with a client that keeps to `reach`, so the website never fetches from its own network.
async fn site_links(domain: &str, reach: Reach) -> Vec<String> {
    let host_re = host_regex(domain);
    let c = crate::reach::client(reach, Duration::from_secs(20), USER_AGENT);
    let mut out = vec![];
    for base in [format!("https://{domain}/"), format!("https://www.{domain}/")] {
        let Ok(r) = c.get(&base).timeout(Duration::from_secs(12)).send().await else { continue };
        let final_url = r.url().clone();
        if let Some(csp) = r.headers().get("content-security-policy").and_then(|v| v.to_str().ok()) {
            out.extend(names_in(&host_re, csp));
        }
        let Ok(body) = r.text().await else { continue };
        let body: String = body.chars().take(2_000_000).collect();
        out.extend(names_in(&host_re, &body));
        for u in script_urls(&final_url, &body, domain) {
            if let Ok(js) = c.get(u).timeout(Duration::from_secs(10)).send().await
                && let Ok(t) = js.text().await {
                    let t: String = t.chars().take(4_000_000).collect();
                    out.extend(names_in(&host_re, &t));
                }
        }
    }
    out
}

fn in_cidr(ip: &IpAddr, cidr: &str) -> bool {
    let (net, bits) = cidr.split_once('/').unwrap();
    match (ip, net.parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(n))) => {
            let b: u32 = bits.parse().unwrap();
            let m = if b == 0 { 0 } else { u32::MAX << (32 - b) };
            (u32::from(*a) & m) == (u32::from(n) & m)
        }
        _ => false,
    }
}

pub fn provider(cname: Option<&str>, ips: &[IpAddr]) -> Option<(String, bool)> {
    if let Some(c) = cname {
        let c = c.trim_end_matches('.').to_lowercase();
        for (suffix, name, managed) in PROVIDERS {
            if c.ends_with(suffix) || c == suffix.trim_start_matches('.') { return Some((name.to_string(), *managed)); }
        }
    }
    if ips.iter().any(|ip| CF_RANGES.iter().any(|r| in_cidr(ip, r))) { return Some(("Cloudflare".into(), false)); }
    None
}

async fn resolve(res: &TokioResolver, name: &str) -> Option<(Vec<IpAddr>, Option<String>)> {
    let fq = format!("{name}.");
    let look = tokio::time::timeout(Duration::from_secs(5), res.lookup_ip(fq.as_str())).await.ok()?.ok()?;
    let ips: Vec<IpAddr> = look.iter().collect();
    if ips.is_empty() { return None; }
    let cname = look.as_lookup().answers().iter().rev().find_map(|r| match &r.data {
        hickory_resolver::proto::rr::RData::CNAME(c) => Some(c.0.to_string()),
        _ => None,
    });
    Some((ips, cname))
}

/// Every candidate name under `domain` with the sources that named it: the domain and www, the
/// names you gave, each (source, names) list, then the common names. Names are trimmed, lowercased
/// and lose a trailing dot; wildcards and names outside the domain are dropped.
fn candidates(domain: &str, extra: &[String], sources: &[(&str, &[String])]) -> BTreeMap<String, BTreeSet<String>> {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut add = |src: &str, n: &str| {
        let n = n.trim().trim_end_matches('.').to_lowercase();
        if !n.starts_with('*') && under(&n, domain) { found.entry(n).or_default().insert(src.to_string()); }
    };
    add("domain", domain);
    add("domain", &format!("www.{domain}"));
    for e in extra { add("you", e); }
    for (src, names) in sources { for n in *names { add(src, n); } }
    for l in COMMON.split_whitespace() { add("DNS name check", &format!("{l}.{domain}")); }
    found
}

/// A candidate that resolved: its name, the sources that named it, its addresses and its CNAME.
type Resolved = (String, BTreeSet<String>, Vec<IpAddr>, Option<String>);

/// Keeps only the addresses `reach` allows; a name left with none is dropped. Returns what is kept
/// and how many names were dropped. Every address a check connects to has passed through here.
fn vet(resolved: Vec<Resolved>, reach: Reach) -> (Vec<Resolved>, usize) {
    let before = resolved.len();
    let kept: Vec<Resolved> = resolved.into_iter().filter_map(|(name, srcs, ips, cname)| {
        let ips = reach.vet(&ips);
        (!ips.is_empty()).then_some((name, srcs, ips, cname))
    }).collect();
    let dropped = before - kept.len();
    (kept, dropped)
}

/// The hosts to check from what the candidates resolved to: `vet`, then `assemble`.
fn hosts_from(domain: &str, resolved: Vec<Resolved>, wild: &BTreeSet<IpAddr>, reach: Reach) -> (Vec<HostInfo>, BTreeMap<String, usize>, usize) {
    let (resolved, dropped) = vet(resolved, reach);
    let (hosts, per_source) = assemble(domain, resolved, wild);
    (hosts, per_source, dropped)
}

/// Turns resolved candidates into hosts and counts hosts per source. With wildcard DNS (`wild` holds
/// the addresses random names resolve to), a name only guessed from the common list whose addresses
/// are all wildcard addresses is not a real host and is dropped. Order: the domain and www first,
/// then names seen by more sources, then fewer labels, then shorter names, then by name.
fn assemble(domain: &str, resolved: Vec<Resolved>, wild: &BTreeSet<IpAddr>) -> (Vec<HostInfo>, BTreeMap<String, usize>) {
    let mut hosts = vec![];
    let mut per_source: BTreeMap<String, usize> = BTreeMap::new();
    for (name, srcs, ips, cname) in resolved {
        let only_guess = srcs.len() == 1 && srcs.contains("DNS name check");
        if only_guess && !wild.is_empty() && ips.iter().all(|i| wild.contains(i)) { continue; }
        for s in &srcs { *per_source.entry(s.clone()).or_default() += 1; }
        hosts.push(HostInfo::new(name, ips, cname, srcs.into_iter().collect()));
    }
    let www = format!("www.{domain}");
    hosts.sort_by_key(|h| (!(h.name == domain || h.name == www), std::cmp::Reverse(h.found_by.len()), h.name.matches('.').count(), h.name.len(), h.name.clone()));
    (hosts, per_source)
}

/// A mail server from an MX record's exchange name; None for the "no mail" record "." (RFC 7505).
fn mx_host(exchange: &str) -> Option<HostInfo> {
    let ex = exchange.trim_end_matches('.').to_lowercase();
    if ex.is_empty() { return None; }
    let prov = provider(Some(&ex), &[]);
    Some(HostInfo { name: ex, ips: vec![], cname: None, provider: prov, found_by: vec!["MX record".into()] })
}

pub async fn discover(domain: &str, extra: &[String], use_osint: bool, reach: Reach) -> Discovery {
    let res = TokioResolver::builder_tokio().and_then(|b| b.build()).expect("DNS resolver");
    let (ct1, ct2, pdns, links) = if use_osint {
        tokio::join!(crtsh(domain), certspotter(domain), otx(domain), site_links(domain, reach))
    } else { (vec![], vec![], vec![], site_links(domain, reach).await) };
    let found = candidates(domain, extra, &[("certificate logs", ct1.as_slice()), ("certificate logs", ct2.as_slice()),
        ("passive DNS", pdns.as_slice()), ("website links", links.as_slice())]);

    // wildcard DNS: if random names resolve, guessed names that land on the same addresses are not real hosts
    let mut wild: BTreeSet<IpAddr> = BTreeSet::new();
    for probe in ["rot8-nx-7f3a91", "rot8-nx-b20c4e"] {
        if let Some((ips, _)) = resolve(&res, &format!("{probe}.{domain}")).await { wild.extend(ips); }
    }
    let candidates = found.len();
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(40));
    let res = std::sync::Arc::new(res);
    let mut tasks = vec![];
    for (name, srcs) in found {
        let (sem, res) = (sem.clone(), res.clone());
        tasks.push(tokio::spawn(async move {
            let _p = sem.acquire().await;
            resolve(&res, &name).await.map(|(ips, cname)| (name, srcs, ips, cname))
        }));
    }
    let mut resolved = vec![];
    for t in tasks {
        if let Ok(Some(r)) = t.await { resolved.push(r); }
    }
    let (hosts, per_source, not_public) = hosts_from(domain, resolved, &wild, reach);

    let mut mx = vec![];
    if let Ok(Ok(look)) = tokio::time::timeout(Duration::from_secs(5), res.mx_lookup(format!("{domain}.").as_str())).await {
        for r in look.answers() {
            if let hickory_resolver::proto::rr::RData::MX(m) = &r.data
                && let Some(h) = mx_host(&m.exchange.to_string()) { mx.push(h); }
        }
    }
    Discovery { hosts, mx, per_source, candidates, wildcard: !wild.is_empty(), not_public }
}

/// Resolves extra names found later (for example inside certificates), keeping only addresses
/// `reach` allows.
pub async fn resolve_more(domain: &str, names: &[String], reach: Reach) -> Vec<HostInfo> {
    let Ok(res) = TokioResolver::builder_tokio().and_then(|b| b.build()) else { return vec![] };
    let mut resolved = vec![];
    for n in names {
        if !under(n, domain) { continue; }
        if let Some((ips, cname)) = resolve(&res, n).await {
            resolved.push((n.clone(), BTreeSet::from(["certificate names".to_string()]), ips, cname));
        }
    }
    more_hosts(resolved, reach)
}

/// Hosts from names resolved after the first round, vetted like the first round.
fn more_hosts(resolved: Vec<Resolved>, reach: Reach) -> Vec<HostInfo> {
    vet(resolved, reach).0.into_iter().map(|(name, srcs, ips, cname)| HostInfo::new(name, ips, cname, srcs.into_iter().collect())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_and_validates_domains() {
        assert_eq!(clean("https://Example.com/path?q=1"), "example.com");
        assert!(valid_domain("api.example.com"));
        assert!(!valid_domain("localhost"));
        assert!(!valid_domain("-bad.example.com"));
        assert!(!valid_domain("exa mple.com"));
    }

    #[test]
    fn detects_providers() {
        assert_eq!(provider(Some("d111.cloudfront.net."), &[]), Some(("AWS CloudFront".into(), false)));
        assert_eq!(provider(Some("example-com.mail.protection.outlook.com"), &[]), Some(("Microsoft 365".into(), true)));
        assert_eq!(provider(None, &["104.16.1.1".parse().unwrap()]), Some(("Cloudflare".into(), false)));
        assert_eq!(provider(None, &["192.0.2.10".parse().unwrap()]), None);
    }
}

#[cfg(test)]
#[path = "tests/discover.rs"]
mod suite;
