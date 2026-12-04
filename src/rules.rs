//! The decision model. Deterministic: the same findings always give the same ranking, and every
//! lock records which rules fired. Core rule (Mosca): rotate now when the years data must stay
//! secret, plus the time the change takes, outlast the years left before the planning year.
use crate::model::*;
use std::collections::BTreeMap;

pub const PLANNING_YEAR: i32 = 2030; // NIST IR 8547 (draft): RSA and ECC deprecated after 2030, disallowed after 2035
pub const ASSUMED_YEARS: f32 = 10.0;

pub fn this_year() -> i32 {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    year_of(secs)
}

/// The calendar year (UTC) of a Unix time in seconds.
fn year_of(secs: u64) -> i32 {
    i64::try_from(secs).ok().and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok()).map_or(1970, |t| t.year())
}

/// Public endpoints become findings so they can merge with configs that serve the same host.
pub fn endpoint_findings(eps: &[Endpoint]) -> Vec<Finding> {
    eps.iter().filter(|e| e.error.is_none() || e.protocol == "Legacy TLS").map(|e| {
        let ssh = e.protocol == "SSH";
        if !e.db.is_empty() {
            return Finding {
                key: format!("ep:{}:{}", e.host, e.port), title: e.host.clone(), what: format!("{} · port {}", e.db, e.port),
                algorithm: if e.plaintext { "no TLS".into() } else if e.kx.is_empty() { "unknown".into() } else { e.kx.clone() },
                place: Place { kind: "Database".into(), path: format!("{}:{}", e.host, e.port), how: format!("{} TLS check", e.db) },
                internet_facing: false, class: Class::DbEndpoint { kind: e.db.clone(), tls: !e.plaintext, pq: e.pq },
                extra: e.cert.as_ref().map(|c| format!("Certificate {} · {} · valid to {}", c.key, c.issuer, c.not_after)),
            };
        }
        Finding {
            key: format!("ep:{}:{}", e.host, e.port),
            title: e.host.clone(),
            what: if ssh { format!("SSH key exchange · port {}", e.port) } else { format!("{} key exchange · port {}", if e.protocol.is_empty() { "TLS" } else { &e.protocol }, e.port) },
            algorithm: if e.kx.is_empty() { "unknown".into() } else { e.kx.clone() },
            place: Place { kind: "Outside".into(), path: format!("{}:{}", e.host, e.port), how: if ssh { "SSH check" } else { "TLS check (rustls)" }.into() },
            internet_facing: true,
            class: if ssh { Class::SshEndpoint { pq: e.pq } } else { Class::TlsEndpoint { protocol: e.protocol.clone(), pq: e.pq, legacy: e.protocol == "Legacy TLS",
                managed: if e.managed { e.provider.clone() } else { None } } },
            extra: e.cert.as_ref().map(|c| if ssh { c.key.clone() } else { format!("Certificate {} · {} · valid to {}", c.key, c.issuer, c.not_after) }),
        }
    }).collect()
}

fn hit(rule: &str, title: &str, detail: String, effect: &str) -> Hit {
    Hit { rule: rule.into(), title: title.into(), detail, effect: effect.into() }
}

/// Merge findings into locks and run the rules on each.
pub fn decide(findings: Vec<Finding>, data_years: Option<f32>) -> Vec<Lock> {
    decide_in(this_year(), findings, data_years)
}

/// `decide` as of the calendar year `now` (the core rule compares it with the planning year).
fn decide_in(now: i32, findings: Vec<Finding>, data_years: Option<f32>) -> Vec<Lock> {
    let mut groups: BTreeMap<String, Vec<Finding>> = BTreeMap::new();
    for f in findings { groups.entry(f.key.clone()).or_default().push(f); }
    // a usable lifetime: 0 to 1000 years (JSON cannot carry NaN or infinity); NaN counts as not answered
    let given = data_years.filter(|y| !y.is_nan()).map(|y| y.clamp(0.0, 1000.0));
    let years = given.unwrap_or(ASSUMED_YEARS);
    let assumed = given.is_none();
    // `raised` and `kept` are the levels the lock gets when the data does or does not outlive the planning year
    let mosca = |hits: &mut Vec<Hit>, raised: Prio, kept: Prio| -> bool {
        let until = now as f32 + years;
        let at_risk = until > PLANNING_YEAR as f32;
        hits.push(hit("M1", if at_risk { "Data must stay secret past 2030" } else { "Data expires before 2030" },
            format!("{} {} years, so until {}", if assumed { "Not answered yet, assuming" } else { "Must stay secret" }, years, until.ceil() as i32),
            &if at_risk { format!("Raises to: {}", raised.label()) } else { format!("Keeps: {}", kept.label()) }));
        at_risk
    };

    let mut locks = vec![];
    for (key, fs) in groups {
        // the most informative finding leads: a live endpoint beats a config beats anything else
        let lead = fs.iter().find(|f| matches!(f.class, Class::TlsEndpoint { .. } | Class::SshEndpoint { .. }))
            .or_else(|| fs.iter().find(|f| matches!(f.class, Class::TlsConfig { .. }))).unwrap_or(&fs[0]).clone();
        let cfg = fs.iter().find_map(|f| if let Class::TlsConfig { pq, tls13, line } = &f.class { Some((*pq, *tls13, line.clone())) } else { None });
        let mut places: Vec<Place> = vec![];
        for f in &fs { if !places.iter().any(|p| p.path == f.place.path) { places.push(f.place.clone()); } }
        let mut hits = vec![];
        let (mut prio, fix, action);
        match &lead.class {
            Class::TlsEndpoint { pq: false, managed: Some(p), .. } => {
                hits.push(hit("R8", "Run by a platform: you cannot set its TLS key exchange", format!("Served by {p}"), "Sets: Vendor"));
                (prio, fix, action) = (Prio::Vendor, "Ask vendor".into(), format!("Ask {p} when it will offer hybrid post-quantum key exchange"));
            }
            Class::ImageTls { capable, summary } => {
                if *capable {
                    hits.push(hit("R9", "The image's TLS library can offer hybrid post-quantum key exchange", summary.clone(), "Sets: Safe"));
                    (prio, fix, action) = (Prio::Safe, "—".into(), "Turn on X25519MLKEM768 in the server config if it is not on".into());
                } else {
                    hits.push(hit("R11", "The image's TLS library cannot offer hybrid post-quantum key exchange", summary.clone(), "Sets: Next"));
                    (prio, fix, action) = (Prio::Next, "Upgrade".into(), "Move to a base image with OpenSSL 3.5 or later (or a runtime that bundles it)".into());
                }
            }
            Class::DbEndpoint { kind, tls, pq } => {
                if !*tls {
                    hits.push(hit("D1", "Database accepts connections without TLS", format!("{kind} answered in plaintext"), "Sets: Rotate now"));
                    let how = match kind.as_str() {
                        "PostgreSQL" => "Turn on TLS (ssl = on) and require it with hostssl lines in pg_hba.conf",
                        "MySQL" => "Turn on TLS and set require_secure_transport = ON",
                        "Redis" => "Serve TLS on tls-port and close the plaintext port",
                        _ => "Set net.tls.mode: requireTLS",
                    };
                    (prio, fix, action) = (Prio::Now, "Config change".into(), how.to_string());
                } else if *pq {
                    hits.push(hit("R9", "Hybrid post-quantum key exchange already on", format!("{kind} accepted X25519MLKEM768"), "Sets: Safe"));
                    (prio, fix, action) = (Prio::Safe, "—".into(), "Post-quantum key exchange on".into());
                } else {
                    hits.push(hit("D2", "Database TLS without post-quantum key exchange", format!("{kind} offers {}", lead.algorithm), "Sets: Next"));
                    (prio, fix, action) = (Prio::Next, "Upgrade".into(), "Run the database on OpenSSL 3.5 or later and allow X25519MLKEM768 in its TLS groups".into());
                }
            }
            Class::DbConn { kind } => {
                hits.push(hit("D3", "Database connection string without TLS", format!("{kind} connection that does not require TLS"), "Sets: Next"));
                (prio, fix, action) = (Prio::Next, "Config change".into(), match kind.as_str() {
                    "PostgreSQL" => "Add sslmode=verify-full to the connection string", "MySQL" => "Add ssl-mode=VERIFY_IDENTITY (or tls=true)",
                    "Redis" => "Use rediss:// (TLS) instead of redis://", _ => "Add tls=true to the connection string" }.into());
            }
            Class::VendorService { provider } => {
                hits.push(hit("R8", "Service run by a vendor", format!("{} is handled by {provider}", lead.what), "Sets: Vendor"));
                (prio, fix, action) = (Prio::Vendor, "Ask vendor".into(), format!("Ask {provider} for its post-quantum plan for this service"));
            }
            Class::TlsEndpoint { protocol, pq, legacy, .. } => {
                if *pq {
                    hits.push(hit("R9", "Hybrid post-quantum key exchange already on", "The server accepted X25519MLKEM768".into(), "Sets: Safe"));
                    (prio, fix, action) = (Prio::Safe, "—".to_string(), "Post-quantum key exchange on".to_string());
                } else {
                    let risk = mosca(&mut hits, Prio::Now, Prio::Next);
                    let port = lead.key.rsplit(':').next().filter(|p| p.parse::<u16>().is_ok()).unwrap_or("443");
                    hits.insert(0, hit(if risk { "R1" } else { "R2" }, "Internet-facing key exchange without post-quantum protection",
                        format!("{} only, offered to everyone on port {port}", lead.algorithm), "Sets: Next"));
                    prio = if risk { Prio::Now } else { Prio::Next };
                    if *legacy || protocol == "TLS 1.2" {
                        hits.push(hit("R10", "TLS 1.2 or older, or RSA key transport", format!("Negotiated {}", if *legacy { "a legacy handshake" } else { "TLS 1.2" }), "One level up"));
                        prio = prio.up();
                        fix = if *legacy { "Retire".into() } else { "Upgrade".into() };
                        action = if *legacy { "Retire or upgrade: no modern key exchange".into() } else { "Move to TLS 1.3, then turn on hybrid key exchange".into() };
                    } else {
                        match &cfg {
                            Some((_, _, Some(_))) => {
                                hits.push(hit("F2", "The fix is a config change on a supported proxy", "Config found in your repository".into(), "Quick win"));
                                fix = "Quick win".into();
                            }
                            _ => fix = "Config change".into(),
                        }
                        action = "Turn on hybrid key exchange (X25519MLKEM768)".into();
                    }
                }
            }
            Class::SshEndpoint { pq } | Class::SshConfig { pq } => {
                if *pq {
                    hits.push(hit("R9", "Hybrid post-quantum key exchange already on", "mlkem768x25519 or sntrup761x25519 offered".into(), "Sets: Safe"));
                    (prio, fix, action) = (Prio::Safe, "—".into(), "Post-quantum key exchange on".into());
                } else {
                    let risk = lead.internet_facing && mosca(&mut hits, Prio::Now, Prio::Next);
                    hits.insert(0, hit(if risk { "R1" } else { "R2" }, "SSH key exchange without post-quantum protection", format!("Offers {}", lead.algorithm), "Sets: Next"));
                    prio = if risk { Prio::Now } else { Prio::Next };
                    (fix, action) = ("Upgrade".into(), "Enable mlkem768x25519-sha256 (OpenSSH 9.9 or later)".into());
                }
            }
            Class::TlsConfig { pq, tls13, line } => {
                if *pq {
                    hits.push(hit("R9", "Hybrid post-quantum key exchange already on", "ssl_ecdh_curve includes X25519MLKEM768".into(), "Sets: Safe"));
                    (prio, fix, action) = (Prio::Safe, "—".into(), "Post-quantum key exchange on".into());
                } else {
                    let risk = lead.internet_facing && mosca(&mut hits, Prio::Now, Prio::Next);
                    hits.insert(0, hit(if risk { "R1" } else { "R2" }, "TLS server config without post-quantum key exchange", lead.algorithm.clone(), "Sets: Next"));
                    prio = if risk { Prio::Now } else { Prio::Next };
                    if !*tls13 {
                        hits.push(hit("R10", "TLS 1.2 or older", "ssl_protocols has no TLSv1.3".into(), "One level up"));
                        prio = prio.up();
                    }
                    hits.push(hit("F2", "The fix is a config change", "Needs OpenSSL 3.5 or later in the server".into(), "Quick win"));
                    fix = "Quick win".into();
                    action = match line { Some(_) => "Change to: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;".into(),
                                          None => "Add: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;".into() };
                }
            }
            Class::Certificate { is_ca, year, quantum_safe } => {
                if *quantum_safe {
                    hits.push(hit("R9", "Post-quantum certificate", lead.algorithm.clone(), "Sets: Safe"));
                    (prio, fix, action) = (Prio::Safe, "—".into(), "Already post-quantum".into());
                } else if *is_ca && *year > PLANNING_YEAR {
                    hits.push(hit("R4", "Root or intermediate CA on RSA or ECC, valid past 2030", format!("Valid until {year}"), "Sets: Rotate now"));
                    (prio, fix, action) = (Prio::Now, "Project".into(), "Plan a post-quantum CA (ML-DSA) and a re-issue of everything it signs".into());
                } else {
                    hits.push(hit("R7", "Certificate signature on RSA or ECC", format!("Valid until {year}; post-quantum certificates are not widely supported yet"), "Sets: Later"));
                    (prio, fix, action) = (Prio::Later, "Planned".into(), "Re-issue with a post-quantum certificate when your CA supports it".into());
                }
            }
            Class::PrivateKey => {
                hits.push(hit("S1", "Private key stored in a repository", "Anyone with read access can use it; move it to a secret store".into(), "Sets: Next"));
                (prio, fix, action) = (Prio::Next, "Code change".into(), "Move to a secret store, rotate it, and plan its post-quantum replacement".into());
            }
            Class::CodeEncryption => {
                let risk = mosca(&mut hits, Prio::Next, Prio::Later);
                hits.insert(0, hit("R5", "RSA or ECC protecting stored data", lead.what.clone(), if risk { "Sets: Next" } else { "Sets: Later" }));
                (prio, fix, action) = (if risk { Prio::Next } else { Prio::Later }, "Code change".into(), "Move to ML-KEM (hybrid) envelope encryption".into());
            }
            Class::CodeKeyExchange => {
                let risk = mosca(&mut hits, Prio::Next, Prio::Later);
                hits.insert(0, hit("R5", "Key agreement in application code", lead.what.clone(), if risk { "Sets: Next" } else { "Sets: Later" }));
                (prio, fix, action) = (if risk { Prio::Next } else { Prio::Later }, "Code change".into(), "Add ML-KEM in hybrid with the current curve".into());
            }
            Class::CodeToken => {
                hits.push(hit("R7", "Short-lived tokens signed with RSA or ECC", lead.what.clone(), "Sets: Later"));
                (prio, fix, action) = (Prio::Later, "Planned".into(), "Plan ML-DSA signing once your token libraries support it".into());
            }
            Class::CodeSignature => {
                hits.push(hit("R6", "RSA or ECC signatures in code", lead.what.clone(), "Sets: Later"));
                (prio, fix, action) = (Prio::Later, "Planned".into(), "Plan ML-DSA, starting with anything that signs long-lived artefacts".into());
            }
        }
        let extra = lead.extra.clone().or_else(|| fs.iter().find_map(|f| f.extra.clone()));
        locks.push(Lock {
            id: key, rank: 0, title: lead.title.clone(), what: lead.what.clone(), algorithm: lead.algorithm.clone(), places,
            internet_facing: fs.iter().any(|f| f.internet_facing), data_years: years, assumed, priority: prio, fix, action, hits, extra,
        });
    }
    // rank: priority, then internet-facing, then smallest fix first
    locks.sort_by(|a, b| a.priority.cmp(&b.priority).then(b.internet_facing.cmp(&a.internet_facing))
        .then(fix_order(&a.fix).cmp(&fix_order(&b.fix))).then(a.title.cmp(&b.title)));
    let mut r = 0;
    for l in locks.iter_mut() { if l.priority == Prio::Now { r += 1; l.rank = r; } }
    locks
}

/// Smaller fixes rank first within a priority; asking a vendor comes last.
fn fix_order(fix: &str) -> u8 {
    match fix { "Ask vendor" => 7, "Quick win" => 0, "Config change" => 1, "Upgrade" => 2, "Code change" => 3, "Retire" => 4, "Project" => 5, _ => 6 }
}

pub fn counts(locks: &[Lock]) -> Counts {
    let mut c = Counts::default();
    for l in locks {
        match l.priority { Prio::Now => c.now += 1, Prio::Next => c.next += 1, Prio::Later => c.later += 1, Prio::Vendor => c.vendor += 1, Prio::Safe => c.safe += 1 }
    }
    c
}

/// 0-100, the average over locks: Safe 100, Later 70, Vendor 50, Next 40; Rotate now scores by the
/// size of the fix (config change 30, upgrade 15, code change 10, project or retire 0).
pub fn score(locks: &[Lock]) -> u32 {
    if locks.is_empty() { return 100; }
    let s: u32 = locks.iter().map(|l| match l.priority {
        Prio::Safe => 100, Prio::Later => 70, Prio::Vendor => 50, Prio::Next => 40,
        Prio::Now => match l.fix.as_str() { "Quick win" | "Config change" => 30, "Upgrade" => 15, "Code change" => 10, _ => 0 },
    }).sum();
    (s as f32 / locks.len() as f32).round() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(protocol: &str, kx: &str, pq: bool, provider: Option<(&str, bool)>) -> Endpoint {
        let mut e = Endpoint::new("api.example.com", 443, protocol);
        e.kx = kx.into();
        e.pq = pq;
        if let Some((p, m)) = provider { e.provider = Some(p.into()); e.managed = m; }
        e
    }

    fn one(e: Endpoint) -> Lock {
        decide(endpoint_findings(&[e]), None).remove(0)
    }

    #[test]
    fn hybrid_key_exchange_is_safe() {
        let l = one(ep("TLS 1.3", "X25519MLKEM768", true, None));
        assert_eq!(l.priority, Prio::Safe);
        assert_eq!(l.hits[0].rule, "R9");
    }

    #[test]
    fn classical_tls13_is_rotate_now_with_assumed_lifetime() {
        let l = one(ep("TLS 1.3", "X25519", false, None));
        assert_eq!(l.priority, Prio::Now);
        assert_eq!(l.fix, "Config change");
        assert!(l.assumed);
        assert!(l.hits.iter().any(|h| h.rule == "M1"));
    }

    #[test]
    fn short_lived_data_is_next() {
        let l = decide_in(2026, endpoint_findings(&[ep("TLS 1.3", "X25519", false, None)]), Some(1.0)).remove(0);
        assert_eq!(l.priority, Prio::Next);
    }

    #[test]
    fn tls12_needs_an_upgrade() {
        let l = one(ep("TLS 1.2", "ECDHE P-256", false, None));
        assert_eq!(l.fix, "Upgrade");
        assert!(l.hits.iter().any(|h| h.rule == "R10"));
    }

    #[test]
    fn platform_run_hosts_go_to_the_vendor() {
        let l = one(ep("TLS 1.3", "X25519", false, Some(("Vercel", true))));
        assert_eq!(l.priority, Prio::Vendor);
        assert_eq!(l.hits[0].rule, "R8");
    }

    #[test]
    fn example_repository_ranks_as_expected() {
        let (f, _) = crate::files::scan_dir(std::path::Path::new("examples/demo-repo"), "Repo");
        let locks = decide(f, None);
        let ca = locks.iter().find(|l| l.title == "Example Internal Root CA").expect("CA found");
        assert_eq!(ca.places.len(), 2, "the CA committed twice merges into one lock");
        assert_eq!(ca.priority, Prio::Now);
        let edge = locks.iter().find(|l| l.title == "api.example.internal" && l.what.contains("nginx")).expect("edge config");
        assert_eq!((edge.priority, edge.fix.as_str()), (Prio::Now, "Quick win"));
        let status = locks.iter().find(|l| l.title == "status.example.internal").expect("status config");
        assert_eq!(status.priority, Prio::Safe);
        assert!(score(&locks) < 100);
    }
}

#[cfg(test)]
#[path = "tests/rules.rs"]
mod suite;
