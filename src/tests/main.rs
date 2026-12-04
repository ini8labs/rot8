//! Tests for `main` (a child module of it, so private items are reachable via `super::`).
//! Command-line parsing, database addresses, git remotes, the connection file, the upload decisions,
//! and the report wiring. Network tests only talk to servers on 127.0.0.1 started here.
use super::*;
use crate::testkit::TestApp;
use axum::http::HeaderMap;
use clap::error::ErrorKind;
use clap::CommandFactory;
use proptest::prelude::*;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ------------------------------------------------------------------ helpers

fn parse(args: &[&str]) -> Cmd {
    Cli::try_parse_from(std::iter::once("rot8").chain(args.iter().copied())).unwrap_or_else(|e| panic!("{args:?} should parse: {e}")).cmd
}

fn parse_err(args: &[&str]) -> ErrorKind {
    Cli::try_parse_from(std::iter::once("rot8").chain(args.iter().copied())).expect_err("should not parse").kind()
}

fn ep(host: &str, protocol: &str, kx: &str, pq: bool) -> Endpoint {
    let mut e = Endpoint::new(host, 443, protocol);
    e.kx = kx.into();
    e.pq = pq;
    e
}

fn down(host: &str) -> Endpoint {
    let mut e = Endpoint::new(host, 443, "");
    e.error = Some("Connection refused".into());
    e
}

fn demo_report() -> Report {
    let (f, n) = crate::files::scan_dir(Path::new("examples/demo-repo"), "Repo");
    let run = EngineRun { name: "rot8 file scan (keys, certs, configs, code)".into(), what: "Code".into(), status: "ok".into(), items: n, target: "examples/demo-repo".into(), ..Default::default() };
    build_report("examples/demo-repo", "scan", vec![], f, vec![run], vec![], None)
}

fn install_crypto() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Serves `router` on 127.0.0.1 (a free port) and returns its base url.
async fn serve(router: axum::Router) -> String {
    install_crypto();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    format!("http://{addr}")
}

/// A port on 127.0.0.1 with nothing listening.
fn closed_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A fake dashboard that records every upload (headers and body) and accepts it.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<(HeaderMap, Value)>>>);

impl Seen {
    fn all(&self) -> Vec<(HeaderMap, Value)> { self.0.lock().unwrap().clone() }
}

async fn capture() -> (String, Seen) {
    let seen = Seen::default();
    let s = seen.clone();
    let app = axum::Router::new().route("/api/upload", axum::routing::post(move |h: HeaderMap, axum::Json(v): axum::Json<Value>| {
        let s = s.clone();
        async move { s.0.lock().unwrap().push((h, v)); axum::Json(json!({"ok": true, "dashboard": "/app/w/captured"})) }
    }));
    (serve(app).await, seen)
}

fn never() -> Option<(String, String, String)> { panic!("the saved connection must not be consulted here") }

async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), f).await.expect("finished within 5 s")
}

fn scans_in(t: &TestApp) -> Vec<(String, String)> {
    let c = t.db().lock().unwrap();
    let mut st = c.prepare("SELECT target, json FROM scans ORDER BY id").unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(|r| r.unwrap()).collect()
}

// ------------------------------------------------------------------ command line

#[test]
fn command_line_definition_is_consistent() {
    Cli::command().debug_assert();
}

#[test]
fn check_takes_a_domain_and_has_safe_defaults() {
    let Cmd::Check { domain, hosts, ssh, no_ct, limit, data_years, upload, key, yes, no_upload, out } = parse(&["check", "example.com"]) else { panic!("not check") };
    assert_eq!(domain, "example.com");
    assert!(hosts.is_empty() && ssh.is_empty());
    assert!(!no_ct && !yes && !no_upload);
    assert_eq!(limit, 100);
    assert_eq!(data_years, None);
    assert_eq!((upload, key), (None, None));
    assert_eq!(out, PathBuf::from("rot8-out"));
}

#[test]
fn check_accepts_every_flag_and_repeats_hosts() {
    let c = parse(&["check", "example.com", "--host", "a.example.com", "--host", "b.example.com", "--ssh", "bastion.example.com", "--no-ct", "--limit", "7",
                    "--data-years", "2.5", "--upload", "https://dash.example.com", "--key", "r8k_test", "--yes", "--no-upload", "--out", "/tmp/out"]);
    let Cmd::Check { domain, hosts, ssh, no_ct, limit, data_years, upload, key, yes, no_upload, out } = c else { panic!("not check") };
    assert_eq!(domain, "example.com");
    assert_eq!(hosts, vec!["a.example.com", "b.example.com"]);
    assert_eq!(ssh, vec!["bastion.example.com"]);
    assert!(no_ct && yes && no_upload);
    assert_eq!(limit, 7);
    assert_eq!(data_years, Some(2.5));
    assert_eq!(upload.as_deref(), Some("https://dash.example.com"));
    assert_eq!(key.as_deref(), Some("r8k_test"));
    assert_eq!(out, PathBuf::from("/tmp/out"));
}

#[test]
fn check_without_a_domain_is_an_error() {
    assert_eq!(parse_err(&["check"]), ErrorKind::MissingRequiredArgument);
}

#[test]
fn scan_with_no_flags_scans_nothing_and_writes_to_rot8_out() {
    let Cmd::Scan { domain, repos, images, dbs, kubernetes, all_repo_images, hosts, ssh, no_ct, limit, data_years, upload, key, yes, no_upload, out } = parse(&["scan"]) else { panic!("not scan") };
    assert_eq!(domain, None);
    assert!(repos.is_empty() && images.is_empty() && dbs.is_empty() && hosts.is_empty() && ssh.is_empty());
    assert!(!kubernetes && !all_repo_images && !no_ct && !yes && !no_upload);
    assert_eq!((limit, data_years), (100, None));
    assert_eq!((upload, key), (None, None));
    assert_eq!(out, PathBuf::from("rot8-out"));
}

#[test]
fn scan_accepts_every_flag_and_keeps_list_order() {
    let c = parse(&["scan", "--domain", "example.com", "--repos", "a", "--repos", "b/c", "--images", "postgres:16", "--images", "nginx:1.27",
                    "--db", "postgres://db.example.internal:5432", "--db", "rediss://cache.example.internal:6380", "--kubernetes", "--all-repo-images",
                    "--host", "api.example.com", "--ssh", "git.example.com", "--no-ct", "--limit", "3", "--data-years", "25",
                    "--upload", "http://localhost:8088", "--key", "r8k_x", "--yes", "--no-upload", "--out", "reports"]);
    let Cmd::Scan { domain, repos, images, dbs, kubernetes, all_repo_images, hosts, ssh, no_ct, limit, data_years, upload, key, yes, no_upload, out } = c else { panic!("not scan") };
    assert_eq!(domain.as_deref(), Some("example.com"));
    assert_eq!(repos, vec![PathBuf::from("a"), PathBuf::from("b/c")]);
    assert_eq!(images, vec!["postgres:16", "nginx:1.27"]);
    assert_eq!(dbs, vec!["postgres://db.example.internal:5432", "rediss://cache.example.internal:6380"]);
    assert!(kubernetes && all_repo_images && no_ct && yes && no_upload);
    assert_eq!(hosts, vec!["api.example.com"]);
    assert_eq!(ssh, vec!["git.example.com"]);
    assert_eq!((limit, data_years), (3, Some(25.0)));
    assert_eq!((upload.as_deref(), key.as_deref()), (Some("http://localhost:8088"), Some("r8k_x")));
    assert_eq!(out, PathBuf::from("reports"));
}

#[test]
fn numeric_flags_reject_text_and_negative_numbers() {
    assert_eq!(parse_err(&["scan", "--limit", "lots"]), ErrorKind::ValueValidation);
    assert_eq!(parse_err(&["scan", "--limit", "-1"]), ErrorKind::UnknownArgument, "a negative limit reads as an unknown flag");
    assert_eq!(parse_err(&["check", "example.com", "--data-years", "ten"]), ErrorKind::ValueValidation);
    assert_eq!(parse_err(&["serve", "--port", "70000"]), ErrorKind::ValueValidation);
    assert_eq!(parse_err(&["serve", "--port", "http"]), ErrorKind::ValueValidation);
}

#[test]
fn unknown_flags_and_subcommands_are_errors() {
    assert_eq!(parse_err(&["scan", "--repo", "x"]), ErrorKind::UnknownArgument, "--repos is plural; a typo must not be ignored");
    assert_eq!(parse_err(&["bogus"]), ErrorKind::InvalidSubcommand);
    assert_eq!(parse_err(&["disconnect", "now"]), ErrorKind::UnknownArgument);
}

#[test]
fn a_subcommand_is_required() {
    assert_eq!(parse_err(&[]), ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand);
}

#[test]
fn version_and_help_are_answered_by_clap() {
    assert_eq!(parse_err(&["--version"]), ErrorKind::DisplayVersion);
    assert_eq!(parse_err(&["--help"]), ErrorKind::DisplayHelp);
    assert_eq!(parse_err(&["scan", "--help"]), ErrorKind::DisplayHelp);
    let v = Cli::command().render_version();
    assert_eq!(v.trim(), format!("rot8 {}", env!("CARGO_PKG_VERSION")));
}

#[test]
fn connect_needs_both_url_and_key() {
    let Cmd::Connect { url, key } = parse(&["connect", "--url", "http://localhost:8088", "--key", "r8k_abc"]) else { panic!("not connect") };
    assert_eq!((url.as_str(), key.as_str()), ("http://localhost:8088", "r8k_abc"));
    assert_eq!(parse_err(&["connect", "--url", "http://localhost:8088"]), ErrorKind::MissingRequiredArgument);
    assert_eq!(parse_err(&["connect", "--key", "r8k_abc"]), ErrorKind::MissingRequiredArgument);
}

#[test]
fn login_url_is_optional() {
    assert!(matches!(parse(&["login"]), Cmd::Login { url: None }));
    let Cmd::Login { url } = parse(&["login", "--url", "https://dash.example.com"]) else { panic!("not login") };
    assert_eq!(url.as_deref(), Some("https://dash.example.com"));
}

#[test]
fn disconnect_takes_no_arguments() {
    assert!(matches!(parse(&["disconnect"]), Cmd::Disconnect));
}

#[test]
fn serve_defaults_to_this_machine_on_port_8088() {
    let Cmd::Serve { port, bind, data } = parse(&["serve"]) else { panic!("not serve") };
    assert_eq!((port, bind.as_str(), data.as_str()), (8088, "127.0.0.1", "rot8-data.db"));
    let Cmd::Serve { port, bind, data } = parse(&["serve", "--port", "0", "--bind", "0.0.0.0", "--data", "/var/lib/rot8.db"]) else { panic!("not serve") };
    assert_eq!((port, bind.as_str(), data.as_str()), (0, "0.0.0.0", "/var/lib/rot8.db"));
}

#[test]
fn help_names_every_subcommand() {
    let help = Cli::command().render_long_help().to_string();
    for c in ["check", "scan", "connect", "disconnect", "login", "serve"] {
        assert!(help.contains(c), "help mentions {c}");
    }
}

// ------------------------------------------------------------------ database addresses

#[test]
fn database_addresses_use_each_kinds_default_port() {
    assert_eq!(parse_db("postgres://db.example.internal"), Some(("db.example.internal".into(), "postgres://db.example.internal:5432".into(), 5432, "PostgreSQL")));
    assert_eq!(parse_db("postgresql://db.example.internal").map(|d| (d.2, d.3)), Some((5432, "PostgreSQL")));
    assert_eq!(parse_db("mysql://db.example.internal").map(|d| (d.2, d.3)), Some((3306, "MySQL")));
    assert_eq!(parse_db("mariadb://db.example.internal").map(|d| (d.2, d.3)), Some((3306, "MySQL")));
    assert_eq!(parse_db("redis://cache.example.internal").map(|d| (d.2, d.3)), Some((6379, "Redis")));
    assert_eq!(parse_db("rediss://cache.example.internal").map(|d| (d.2, d.3)), Some((6379, "Redis")));
    assert_eq!(parse_db("mongodb://docs.example.internal").map(|d| (d.2, d.3)), Some((27017, "MongoDB")));
}

#[test]
fn database_scheme_is_case_insensitive_and_kept_in_the_label() {
    assert_eq!(parse_db("POSTGRES://Db.Example.Internal:6000"), Some(("Db.Example.Internal".into(), "POSTGRES://Db.Example.Internal:6000".into(), 6000, "PostgreSQL")));
    assert_eq!(parse_db("rediss://cache.example.internal:6380").map(|d| d.1), Some("rediss://cache.example.internal:6380".into()));
}

#[test]
fn database_credentials_path_and_query_are_dropped() {
    let d = parse_db("mysql://root:s3cret@db.example.internal:3307/app?ssl-mode=REQUIRED").unwrap();
    assert_eq!(d, ("db.example.internal".into(), "mysql://db.example.internal:3307".into(), 3307, "MySQL"));
    assert_eq!(parse_db("postgres://app:p@ss/w0rd@db.example.internal:6543/orders").map(|d| (d.0, d.2)), Some(("db.example.internal".into(), 6543)), "a password with @ and /");
    assert_eq!(parse_db("postgres://db.example.internal:5433?sslmode=require").map(|d| d.2), Some(5433));
    assert_eq!(parse_db("postgres://db.example.internal/orders").map(|d| d.2), Some(5432));
}

#[test]
fn database_ipv6_addresses_are_bracketed_in_the_label_only() {
    // regression: "[fd00::5]" used to be kept with its brackets (no TCP connect possible) and "[::1]" without a port was rejected
    assert_eq!(parse_db("postgres://[fd00::5]:6543/orders"), Some(("fd00::5".into(), "postgres://[fd00::5]:6543".into(), 6543, "PostgreSQL")));
    assert_eq!(parse_db("rediss://[::1]"), Some(("::1".into(), "rediss://[::1]:6379".into(), 6379, "Redis")));
    assert_eq!(parse_db("mysql://user:pw@[2001:db8::7]:3306"), Some(("2001:db8::7".into(), "mysql://[2001:db8::7]:3306".into(), 3306, "MySQL")));
}

#[test]
fn malformed_database_addresses_are_rejected() {
    for bad in ["", "http://db.example.internal", "db.example.internal:5432", "postgres:/db.example.internal", "postgres://", "postgres://:5432",
                "postgres://user:pw@", "postgres://db.example.internal:", "postgres://db.example.internal:abc", "postgres://db.example.internal:65536",
                "postgres://[::1", "postgres://[::1]x", "postgres://[::1]:", "postgres://[]:5432", "postgres://bad host:5432", "mongodb+srv://cluster.example.net"] {
        assert_eq!(parse_db(bad), None, "{bad:?} should be rejected");
    }
}

#[test]
fn databases_that_negotiate_tls_get_their_prelude() {
    assert_eq!(prelude_for("PostgreSQL"), tls::Prelude::Postgres);
    assert_eq!(prelude_for("MySQL"), tls::Prelude::Mysql);
    for k in ["Redis", "MongoDB", "", "postgres"] { assert_eq!(prelude_for(k), tls::Prelude::None, "{k}"); }
}

proptest! {
    #[test]
    fn parse_db_never_panics_on_any_text(s in "\\PC{0,80}") {
        let _ = parse_db(&s);
    }

    #[test]
    fn parse_db_labels_parse_back_to_the_same_target(scheme in prop_oneof![Just("postgres"), Just("POSTGRESQL"), Just("mysql"), Just("mariadb"), Just("redis"), Just("rediss"), Just("mongodb")],
                                                    rest in "\\PC{0,60}") {
        if let Some(d) = parse_db(&format!("{scheme}://{rest}")) {
            prop_assert_eq!(parse_db(&d.1), Some(d.clone()), "label {} must parse back", d.1);
        }
    }

    #[test]
    fn parse_db_keeps_host_and_port_and_never_the_password(scheme in prop_oneof![Just("postgres"), Just("mysql"), Just("rediss"), Just("mongodb")],
                                                          user in "[a-z]{1,8}", pw in "PW[A-Za-z0-9!$%^&*()_+=~@/:-]{0,16}",
                                                          host in "[a-z0-9][a-z0-9.-]{0,30}", port in proptest::option::of(1u16..),
                                                          path in "(/[a-z]{0,8})?") {
        let u = format!("{scheme}://{user}:{pw}@{host}{}{path}", port.map(|p| format!(":{p}")).unwrap_or_default());
        let d = parse_db(&u).expect("well-formed address");
        prop_assert_eq!(&d.0, &host);
        if let Some(p) = port { prop_assert_eq!(d.2, p); }
        prop_assert!(!d.1.contains("PW"), "label {} leaks the password", d.1);
        prop_assert!(!d.1.contains('@'));
    }
}

// ------------------------------------------------------------------ git remotes

#[test]
fn remote_labels_drop_scheme_credentials_port_and_dot_git() {
    for (url, want) in [
        ("https://git.example.com/example-org/app.git", "git.example.com/example-org/app"),
        ("https://ci-bot:token123@git.example.com/example-org/app.git", "git.example.com/example-org/app"),
        ("http://git.example.com/team/app", "git.example.com/team/app"),
        ("git@git.example.com:example-org/app.git", "git.example.com/example-org/app"),
        ("ssh://git@git.example.com/example-org/app.git", "git.example.com/example-org/app"),
        ("https://git.example.com/example-org/app/", "git.example.com/example-org/app"),
        ("  https://git.example.com/example-org/app.git  ", "git.example.com/example-org/app"),
        ("/srv/git/app.git", "/srv/git/app"),
        ("", ""),
    ] {
        assert_eq!(remote_label(url), want, "{url}");
    }
}

#[test]
fn remote_labels_drop_ports_of_url_style_remotes() {
    // regression: the port used to become a path segment ("gitlab.example.com/2222/team/app")
    assert_eq!(remote_label("ssh://git@gitlab.example.com:2222/team/app.git"), "gitlab.example.com/team/app");
    assert_eq!(remote_label("https://git.example.com:8443/team/app"), "git.example.com/team/app");
    // regression: only https, http and ssh were understood ("git///git.example.org/project")
    assert_eq!(remote_label("git://git.example.org/project.git"), "git.example.org/project");
}

#[test]
fn origin_is_preferred_over_other_remotes_and_submodules_are_ignored() {
    let cfg = "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://git.example.com/upstream-org/app.git\n[remote \"origin\"]\n\turl = git@git.example.com:example-org/app.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n";
    assert_eq!(origin_url(cfg).as_deref(), Some("git@git.example.com:example-org/app.git"));
    let only_upstream = "[remote \"upstream\"]\nurl=https://git.example.com/upstream-org/app.git\n";
    assert_eq!(origin_url(only_upstream).as_deref(), Some("https://git.example.com/upstream-org/app.git"), "url=value without spaces, first remote");
    let submodule_only = "[submodule \"vendor/lib\"]\n\turl = https://git.example.com/example-org/lib.git\n";
    assert_eq!(origin_url(submodule_only), None, "a submodule's url is not this repository's remote");
    assert_eq!(origin_url("[remote \"origin\"]\n\tpushurl = https://push.example.com/x.git\n"), None, "pushurl is not url");
    assert_eq!(origin_url(""), None);
}

#[test]
fn git_remote_reads_the_repositorys_config() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(git_remote(d.path()), "", "not a git repository");
    std::fs::create_dir(d.path().join(".git")).unwrap();
    std::fs::write(d.path().join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    assert_eq!(git_remote(d.path()), "", "no remote");
    std::fs::write(d.path().join(".git/config"), "[remote \"origin\"]\n\turl = https://deploy:abc123@git.example.com/example-org/app.git\n").unwrap();
    assert_eq!(git_remote(d.path()), "Hosted at git.example.com/example-org/app");
}

proptest! {
    #[test]
    fn remote_labels_never_contain_credentials(user in "[a-z][a-z0-9-]{0,10}", pw in "PW[A-Za-z0-9._~!$&'()*+,;=:-]{0,20}", host in "[a-z0-9][a-z0-9.-]{0,20}",
                                               org in "[a-z0-9-]{1,12}", repo in "[a-z0-9_-]{1,12}", port in proptest::option::of(1u16..)) {
        let p = port.map(|p| format!(":{p}")).unwrap_or_default();
        let want = format!("{host}/{org}/{repo}");
        prop_assert_eq!(remote_label(&format!("https://{user}:{pw}@{host}{p}/{org}/{repo}.git")), want.clone());
        prop_assert_eq!(remote_label(&format!("ssh://{user}@{host}{p}/{org}/{repo}.git")), want.clone());
        prop_assert_eq!(remote_label(&format!("{user}@{host}:{org}/{repo}.git")), want);
    }

    #[test]
    fn remote_label_never_panics(s in "\\PC{0,80}") {
        let _ = remote_label(&s);
        let _ = origin_url(&s);
    }
}

// ------------------------------------------------------------------ the connection file

#[test]
fn config_lives_under_xdg_config_home_else_home() {
    assert_eq!(config_path_from(Some("/cfg".into()), Some("/home/dev".into())), PathBuf::from("/cfg/rot8/config.json"));
    assert_eq!(config_path_from(None, Some("/home/dev".into())), PathBuf::from("/home/dev/.config/rot8/config.json"));
}

#[test]
fn empty_or_relative_xdg_config_home_is_ignored() {
    // regression: XDG_CONFIG_HOME="" put the upload key in ./rot8/config.json, in whatever directory rot8 ran
    assert_eq!(config_path_from(Some("".into()), Some("/home/dev".into())), PathBuf::from("/home/dev/.config/rot8/config.json"));
    assert_eq!(config_path_from(Some("relative/cfg".into()), Some("/home/dev".into())), PathBuf::from("/home/dev/.config/rot8/config.json"));
}

#[test]
fn saved_connection_reads_back() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("deep/er/rot8/config.json");
    save_config_to(&p, "http://localhost:8088", "r8k_abc", "Payments team").unwrap();
    assert_eq!(connected_from(None, None, &p), Some(("http://localhost:8088".into(), "r8k_abc".into(), "Payments team".into())));
    let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    assert_eq!(v, json!({"url": "http://localhost:8088", "key": "r8k_abc", "workspace": "Payments team"}));
}

#[cfg(unix)]
#[test]
fn saved_connection_is_readable_by_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    save_config_to(&p, "http://localhost:8088", "r8k_abc", "ws").unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    // an existing, world-readable file with longer content is tightened and fully replaced
    std::fs::write(&p, "x".repeat(4096)).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    save_config_to(&p, "http://localhost:8088", "r8k_new", "ws").unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(connected_from(None, None, &p).map(|c| c.1), Some("r8k_new".into()));
}

#[test]
fn environment_connection_wins_over_the_saved_one() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    save_config_to(&p, "http://saved.example.com", "r8k_saved", "Saved").unwrap();
    assert_eq!(connected_from(Some("https://dash.example.com/".into()), Some("r8k_env".into()), &p),
               Some(("https://dash.example.com".into(), "r8k_env".into(), String::new())));
    // half an environment, or empty values, falls back to the file
    for (u, k) in [(Some("https://dash.example.com"), None), (None, Some("r8k_env")), (Some(""), Some("r8k_env")), (Some("https://dash.example.com"), Some(""))] {
        assert_eq!(connected_from(u.map(String::from), k.map(String::from), &p).map(|c| c.1), Some("r8k_saved".into()), "{u:?} {k:?}");
    }
}

#[test]
fn missing_or_broken_connection_files_mean_not_connected() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    assert_eq!(connected_from(None, None, &p), None, "no file");
    for bad in ["", "not json", "[]", r#"{"url": "http://localhost:8088"}"#, r#"{"key": "r8k_abc"}"#, r#"{"url": 1, "key": "r8k_abc"}"#,
                r#"{"url": "http://localhost:8088", "key": ""}"#, r#"{"url": "", "key": "r8k_abc"}"#] {
        std::fs::write(&p, bad).unwrap();
        assert_eq!(connected_from(None, None, &p), None, "{bad}");
    }
}

#[test]
fn connection_without_a_workspace_name_still_counts() {
    // regression: a file without "workspace" was treated as not connected
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    std::fs::write(&p, r#"{"url": "http://localhost:8088/", "key": "r8k_abc"}"#).unwrap();
    assert_eq!(connected_from(None, None, &p), Some(("http://localhost:8088".into(), "r8k_abc".into(), String::new())));
}

#[test]
fn disconnect_removes_the_file_once() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("config.json");
    assert!(!disconnect_at(&p).unwrap(), "nothing to forget");
    save_config_to(&p, "http://localhost:8088", "r8k_abc", "ws").unwrap();
    assert!(disconnect_at(&p).unwrap());
    assert!(!p.exists());
    assert!(!disconnect_at(&p).unwrap());
}

#[test]
fn login_goes_to_the_flag_then_rot8_url_then_rot8_io() {
    assert_eq!(login_base(Some("https://dash.example.com/".into()), Some("http://env.example.com".into())), "https://dash.example.com");
    assert_eq!(login_base(None, Some("http://localhost:8088/".into())), "http://localhost:8088");
    assert_eq!(login_base(None, None), "https://rot8.ini8labs.tech");
    assert_eq!(login_base(None, Some(String::new())), "https://rot8.ini8labs.tech", "an empty ROT8_URL is not an address");
    assert_eq!(login_base(Some(String::new()), Some("http://env.example.com".into())), "http://env.example.com");
}

#[test]
fn login_poll_answers_are_understood() {
    assert_eq!(poll_status(&json!({"status": "approved", "key": "r8k_abc", "workspace": "Payments"})).unwrap(),
               Poll::Approved { key: "r8k_abc".into(), workspace: "Payments".into() });
    assert_eq!(poll_status(&json!({"status": "approved", "key": "r8k_abc"})).unwrap(),
               Poll::Approved { key: "r8k_abc".into(), workspace: "your workspace".into() });
    assert_eq!(poll_status(&json!({"status": "denied"})).unwrap(), Poll::Denied);
    assert_eq!(poll_status(&json!({"status": "expired"})).unwrap(), Poll::Expired);
    assert_eq!(poll_status(&json!({"status": "pending"})).unwrap(), Poll::Pending);
    assert_eq!(poll_status(&json!({})).unwrap(), Poll::Pending, "no answer yet");
    assert_eq!(poll_status(&json!(42)).unwrap(), Poll::Pending);
}

#[test]
fn an_approved_login_without_a_key_is_an_error_not_an_empty_key() {
    let e = poll_status(&json!({"status": "approved", "workspace": "Payments"})).unwrap_err().to_string();
    assert!(e.contains("sent no key"), "{e}");
    assert!(poll_status(&json!({"status": "approved", "key": ""})).is_err());
}

// ------------------------------------------------------------------ upload decisions

#[test]
fn only_y_or_yes_sends() {
    for yes in ["y", "Y", "yes", "YES", "Yes", " y\n", "yes\r\n"] { assert!(confirmed(yes), "{yes:?}"); }
    for no in ["", "\n", "n", "no", "N", "yess", "y y", "ok", "sure"] { assert!(!confirmed(no), "{no:?}"); }
}

#[test]
fn no_upload_means_no_live_view_whatever_else_is_given() {
    let (u, k) = (Some("http://localhost:8088".to_string()), Some("r8k_abc".to_string()));
    assert_eq!(live_target(&u, &k, true, true, never), None);
    assert_eq!(live_target(&None, &None, false, true, never), None);
}

#[test]
fn explicit_upload_streams_live_only_when_it_will_not_ask() {
    let (u, k) = (Some("http://localhost:8088/".to_string()), Some("r8k_abc".to_string()));
    assert_eq!(live_target(&u, &k, true, false, never), Some(("http://localhost:8088".into(), "r8k_abc".into())));
    assert_eq!(live_target(&u, &k, false, false, never), None, "it asks first, so nothing streams before the answer");
    assert_eq!(live_target(&u, &None, true, false, never), None, "no key, no live view");
}

#[test]
fn connected_machines_stream_live_unless_an_upload_url_is_given() {
    let conn = || Some(("http://dash.example.com".to_string(), "r8k_saved".to_string(), "Saved".to_string()));
    assert_eq!(live_target(&None, &None, false, false, conn), Some(("http://dash.example.com".into(), "r8k_saved".into())));
    assert_eq!(live_target(&None, &Some("r8k_flag".into()), false, false, conn), Some(("http://dash.example.com".into(), "r8k_saved".into())), "--key alone does not change the target");
    assert_eq!(live_target(&None, &None, false, false, || None), None);
}

#[test]
fn uploads_never_carry_code_snippets() {
    let r = demo_report();
    let with_code: Vec<&Lock> = r.locks.iter().filter(|l| l.id.starts_with("code:")).collect();
    assert!(!with_code.is_empty() && with_code.iter().all(|l| l.extra.is_some()), "the demo repository has code locks with snippets");
    let u = upload_copy(&r);
    assert!(u.locks.iter().filter(|l| l.id.starts_with("code:")).all(|l| l.extra.is_none()));
    let kept = |r: &Report| r.locks.iter().filter(|l| !l.id.starts_with("code:")).map(|l| l.extra.clone()).collect::<Vec<_>>();
    assert_eq!(kept(&u), kept(&r), "other details stay");
    assert_eq!(u.locks.len(), r.locks.len());
}

// ------------------------------------------------------------------ scan planning

#[test]
fn scan_is_named_after_domain_then_cluster_then_first_target() {
    let repos = vec![PathBuf::from("services/api"), PathBuf::from("services/web")];
    let images = vec!["postgres:16".to_string()];
    let dbs = vec![parse_db("postgres://db.example.internal").unwrap()];
    assert_eq!(scan_target(Some("https://Example.COM/login"), true, &repos, &images, &dbs), "example.com");
    assert_eq!(scan_target(None, true, &repos, &images, &dbs), "Kubernetes cluster");
    assert_eq!(scan_target(None, false, &repos, &images, &dbs), "services/api");
    assert_eq!(scan_target(None, false, &[], &images, &dbs), "postgres:16");
    assert_eq!(scan_target(None, false, &[], &[], &dbs), "db.example.internal");
    assert_eq!(scan_target(None, false, &[], &[], &[]), "");
}

fn repo_with_compose() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("docker-compose.yml"), "services:\n  db:\n    image: postgres:16\n  web:\n    image: nginx:1.27\n  cache:\n    image: \"redis:7\"\n").unwrap();
    d
}

#[test]
fn repositories_add_their_database_images_only_by_default() {
    let d = repo_with_compose();
    let repos = vec![d.path().to_path_buf()];
    let (mut images, mut notes) = (vec!["redis:7".to_string()], vec![]);
    add_repo_images(&mut images, &mut notes, &repos, false);
    assert_eq!(images, vec!["redis:7", "postgres:16"], "redis was already listed, nginx is not a database");
    assert_eq!(notes, vec![format!("postgres:16 is referenced in {} (PostgreSQL database); scanned as an image.", d.path().display())]);
}

#[test]
fn all_repo_images_adds_every_image() {
    let d = repo_with_compose();
    let (mut images, mut notes) = (vec![], vec![]);
    add_repo_images(&mut images, &mut notes, &[d.path().to_path_buf()], true);
    assert_eq!(images, vec!["postgres:16", "nginx:1.27", "redis:7"]);
    assert_eq!(notes[1], format!("nginx:1.27 is referenced in {}; scanned as an image.", d.path().display()));
    assert_eq!(notes.len(), 3);
}

#[test]
fn at_most_forty_images_are_scanned() {
    let (mut images, mut notes): (Vec<String>, Vec<String>) = ((0..45).map(|i| format!("app{i}:1")).collect(), vec![]);
    add_repo_images(&mut images, &mut notes, &[], false);
    assert_eq!(images.len(), MAX_IMAGES);
    assert_eq!(images.last().map(String::as_str), Some("app39:1"), "the first ones are kept");
    assert_eq!(notes, vec!["45 images found; the first 40 were scanned.".to_string()]);
    let (mut images, mut notes): (Vec<String>, Vec<String>) = ((0..40).map(|i| format!("app{i}:1")).collect(), vec![]);
    add_repo_images(&mut images, &mut notes, &[], false);
    assert_eq!((images.len(), notes.len()), (40, 0), "exactly the limit is not cut");
}

#[test]
fn files_count_comes_from_the_last_file_scan() {
    let run = |name: &str, items| EngineRun { name: name.into(), items, ..Default::default() };
    assert_eq!(run_files(&[]), 0);
    assert_eq!(run_files(&[run("cbomkit-theia", 9)]), 0);
    assert_eq!(run_files(&[run("rot8 file scan (keys, certs, configs, code)", 3), run("cbomkit-theia", 9), run("rot8 file scan (keys, certs, configs, code)", 5), run("cbomkit-theia", 1)]), 5);
}

// ------------------------------------------------------------------ report wiring

#[test]
fn timestamps_read_like_4_december_2026_09_05_utc() {
    let re = regex::Regex::new(r"^\d{1,2} (January|February|March|April|May|June|July|August|September|October|November|December) \d{4}, \d{2}:\d{2} UTC$").unwrap();
    let s = now_string();
    assert!(re.is_match(&s), "{s}");
}

#[test]
fn report_ranks_reachable_endpoints_and_keeps_unreachable_ones_listed() {
    let eps = vec![ep("pq.example.com", "TLS 1.3", "X25519MLKEM768", true), ep("classic.example.com", "TLS 1.3", "X25519", false), down("down.example.com")];
    let engines = vec![EngineRun { name: "e1".into(), note: "Engine note.".into(), ..Default::default() }, EngineRun { name: "e2".into(), ..Default::default() }];
    let r = build_report("example.com", "check", eps, vec![], engines, vec!["First note.".into()], None);
    assert_eq!((r.target.as_str(), r.mode.as_str()), ("example.com", "check"));
    assert_eq!(r.endpoints.len(), 3, "unreachable endpoints stay in the list");
    assert_eq!(r.findings, 2, "only reachable endpoints become findings");
    let ids: Vec<&str> = r.locks.iter().map(|l| l.id.as_str()).collect();
    assert_eq!(ids, vec!["ep:classic.example.com:443", "ep:pq.example.com:443"], "rotate-now first");
    let classic = &r.locks[0];
    assert_eq!((classic.priority, classic.rank, classic.fix.as_str()), (Prio::Now, 1, "Config change"));
    assert_eq!(classic.hits.iter().map(|h| h.rule.as_str()).collect::<Vec<_>>(), vec!["R1", "M1"]);
    assert!(classic.assumed && classic.internet_facing && classic.data_years == 10.0);
    assert_eq!((r.locks[1].priority, r.locks[1].rank), (Prio::Safe, 0));
    assert_eq!((r.counts.now, r.counts.next, r.counts.later, r.counts.vendor, r.counts.safe), (1, 0, 0, 0, 1));
    assert_eq!(r.score, 65, "(30 for a rotate-now config change + 100 for safe) / 2");
    assert_eq!(r.engines.len(), 2);
    assert_eq!(r.notes, vec![
        "First note.".to_string(),
        "Engine note.".to_string(),
        "Data lifetimes not answered yet: assumed 10 years, the worst case. Pass --data-years to change it.".to_string(),
        "Planning year 2030: RSA and ECC deprecated after 2030 and disallowed after 2035 (NIST IR 8547, draft).".to_string(),
    ]);
}

#[test]
fn answered_data_lifetime_is_used_and_not_called_an_assumption() {
    let r = build_report("example.com", "check", vec![ep("classic.example.com", "TLS 1.3", "X25519", false)], vec![], vec![], vec![], Some(1.0));
    let l = &r.locks[0];
    assert!(!l.assumed);
    assert_eq!(l.data_years, 1.0);
    let at_risk = rules::this_year() + 1 > rules::PLANNING_YEAR;
    assert_eq!(l.priority, if at_risk { Prio::Now } else { Prio::Next });
    assert_eq!(l.hits[0].rule, if at_risk { "R1" } else { "R2" });
    assert!(!r.notes.iter().any(|n| n.contains("not answered")));
    assert_eq!(r.notes.len(), 1, "only the planning-year note");
}

#[test]
fn config_and_endpoint_for_the_same_host_merge_into_one_lock() {
    let cfg = Finding { key: "ep:classic.example.com:443".into(), title: "classic.example.com".into(), what: "TLS server config (nginx)".into(), algorithm: "X25519 · prime256v1".into(),
        place: Place { kind: "Config".into(), path: "repo/nginx/edge.conf:12".into(), how: "nginx config".into() }, internet_facing: true,
        class: Class::TlsConfig { pq: false, tls13: true, line: Some("ssl_ecdh_curve X25519:prime256v1;".into()) }, extra: None };
    let r = build_report("example.com", "scan", vec![ep("classic.example.com", "TLS 1.3", "X25519", false)], vec![cfg], vec![], vec![], None);
    assert_eq!(r.findings, 2, "findings are counted before merging");
    assert_eq!(r.locks.len(), 1);
    let l = &r.locks[0];
    assert_eq!(l.what, "TLS 1.3 key exchange · port 443", "the live endpoint leads");
    assert_eq!(l.fix, "Quick win", "the config line makes it a quick win");
    assert_eq!(l.places.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(), vec!["repo/nginx/edge.conf:12", "classic.example.com:443"]);
    assert_eq!(r.score, 30);
}

#[test]
fn empty_report_scores_100_with_no_locks() {
    let r = build_report("examples/empty", "scan", vec![], vec![], vec![], vec![], Some(5.0));
    assert!(r.locks.is_empty() && r.endpoints.is_empty());
    assert_eq!((r.findings, r.score), (0, 100));
    assert_eq!((r.counts.now, r.counts.next, r.counts.later, r.counts.vendor, r.counts.safe), (0, 0, 0, 0, 0));
    assert_eq!(r.notes.len(), 1);
}

#[test]
fn demo_repository_counts_add_up() {
    let r = demo_report();
    let c = &r.counts;
    assert_eq!(c.now + c.next + c.later + c.vendor + c.safe, r.locks.len());
    assert!(r.findings > r.locks.len(), "the CA committed twice merges");
    let ranks: Vec<usize> = r.locks.iter().filter(|l| l.priority == Prio::Now).map(|l| l.rank).collect();
    assert_eq!(ranks, (1..=c.now).collect::<Vec<_>>(), "rotate-now locks are ranked 1..n in order");
    assert!(r.locks.windows(2).all(|w| w[0].priority <= w[1].priority), "sorted by priority");
    assert!(r.locks.iter().all(|l| l.priority == Prio::Now || l.rank == 0));
}

#[test]
fn reports_are_written_as_html_json_and_cbom() {
    let d = tempfile::tempdir().unwrap();
    let out = d.path().join("nested/out");
    let r = demo_report();
    write_out(&r, &out).unwrap();
    let back: Report = serde_json::from_slice(&std::fs::read(out.join("rot8-report.json")).unwrap()).unwrap();
    assert_eq!((back.target.as_str(), back.locks.len(), back.score), (r.target.as_str(), r.locks.len(), r.score));
    let cbom: Value = serde_json::from_slice(&std::fs::read(out.join("rot8-cbom.json")).unwrap()).unwrap();
    assert_eq!((cbom["bomFormat"].as_str(), cbom["specVersion"].as_str()), (Some("CycloneDX"), Some("1.6")));
    assert_eq!(cbom["components"].as_array().map(Vec::len), Some(r.locks.len()));
    let html = std::fs::read_to_string(out.join("rot8-report.html")).unwrap();
    assert!(html.starts_with("<!doctype html>"));
    assert!(html.contains("<title>Rot8 · examples/demo-repo</title>"));
    let mut names: Vec<_> = std::fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, vec!["rot8-cbom.json", "rot8-report.html", "rot8-report.json"]);
}

#[test]
fn report_target_is_escaped_in_html() {
    let d = tempfile::tempdir().unwrap();
    let r = build_report("<script>alert(1)</script>", "scan", vec![], vec![], vec![], vec![], None);
    write_out(&r, &d.path().to_path_buf()).unwrap();
    let html = std::fs::read_to_string(d.path().join("rot8-report.html")).unwrap();
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[test]
fn writing_into_a_file_instead_of_a_folder_fails() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("taken");
    std::fs::write(&f, "a file").unwrap();
    assert!(write_out(&demo_report(), &f).is_err());
}

// ------------------------------------------------------------------ talking to a dashboard (127.0.0.1 only)

#[tokio::test]
async fn connect_saves_the_workspace_a_valid_key_belongs_to() {
    let t = TestApp::new();
    let (uid, _) = t.user("owner@example.com");
    let (_, key, _) = t.workspace(uid, "Payments team");
    let url = serve(t.router.clone()).await;
    let cfg = t.dir.path().join("home/rot8/config.json");
    let (name, base) = within(connect_to(&format!("{url}/"), &key, &cfg)).await.unwrap();
    assert_eq!((name.as_str(), base.as_str()), ("Payments team", url.as_str()));
    assert_eq!(connected_from(None, None, &cfg), Some((url, key, "Payments team".into())));
}

#[tokio::test]
async fn connect_rejects_an_unknown_key_and_saves_nothing() {
    let t = TestApp::new();
    let url = serve(t.router.clone()).await;
    let cfg = t.dir.path().join("config.json");
    let e = within(connect_to(&url, "r8k_00000000000000000000000000000000", &cfg)).await.unwrap_err().to_string();
    assert_eq!(e, format!("the dashboard at {url} did not accept this key"));
    assert!(!cfg.exists());
}

#[tokio::test]
async fn connect_to_a_dashboard_that_is_not_running_fails() {
    install_crypto();
    let d = tempfile::tempdir().unwrap();
    let cfg = d.path().join("config.json");
    assert!(within(connect_to(&format!("http://127.0.0.1:{}", closed_port()), "r8k_abc", &cfg)).await.is_err());
    assert!(!cfg.exists());
}

#[tokio::test]
async fn upload_is_stored_in_the_workspace() {
    let t = TestApp::new();
    let (uid, _) = t.user("owner@example.com");
    let (_, key, view) = t.workspace(uid, "Payments team");
    let url = serve(t.router.clone()).await;
    let r = demo_report();
    within(send(&r, &url, Some(&key), true, None)).await.unwrap();
    let stored = scans_in(&t);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].0, "examples/demo-repo");
    let back: Report = serde_json::from_str(&stored[0].1).unwrap();
    assert_eq!((back.locks.len(), back.score, back.findings), (r.locks.len(), r.score, r.findings));
    assert!(back.locks.iter().filter(|l| l.id.starts_with("code:")).all(|l| l.extra.is_none()));
    let page = t.get(&format!("/app/w/{view}/scans"), Some(&t.user("owner@example.com").1)).await;
    assert!(page.body.contains("examples/demo-repo"));
}

#[tokio::test]
async fn refused_upload_is_an_error_and_stores_nothing() {
    // regression: a refused upload printed "Upload failed" but the scan still exited 0
    let t = TestApp::new();
    let url = serve(t.router.clone()).await;
    let e = within(send(&demo_report(), &url, Some("r8k_00000000000000000000000000000000"), true, None)).await.unwrap_err().to_string();
    assert_eq!(e, format!("upload to {url} failed: unknown upload key"));
    assert!(scans_in(&t).is_empty());
}

#[tokio::test]
async fn upload_to_something_that_is_not_a_dashboard_is_an_error() {
    let url = serve(axum::Router::new()).await;
    let e = within(send(&demo_report(), &url, Some("r8k_abc"), true, None)).await.unwrap_err().to_string();
    assert_eq!(e, format!("upload to {url} failed: no answer"));
}

#[tokio::test]
async fn upload_without_a_key_fails_before_sending() {
    let (url, seen) = capture().await;
    let e = within(send(&demo_report(), &url, None, true, None)).await.unwrap_err().to_string();
    assert_eq!(e, "--upload needs --key (your workspace upload key)");
    assert!(seen.all().is_empty());
}

#[tokio::test]
async fn upload_sends_the_key_the_live_run_and_no_code() {
    let (url, seen) = capture().await;
    let r = demo_report();
    within(send(&r, &format!("{url}/"), Some("r8k_abc"), true, Some("run123"))).await.unwrap();
    let got = seen.all();
    assert_eq!(got.len(), 1, "one POST to /api/upload (a trailing slash in the url is fine)");
    let (h, body) = &got[0];
    assert_eq!(h.get("authorization").and_then(|v| v.to_str().ok()), Some("Bearer r8k_abc"));
    assert_eq!(h.get("x-rot8-run").and_then(|v| v.to_str().ok()), Some("run123"));
    let sent: Report = serde_json::from_value(body.clone()).unwrap();
    assert_eq!(sent.locks.len(), r.locks.len());
    assert!(sent.locks.iter().filter(|l| l.id.starts_with("code:")).all(|l| l.extra.is_none()), "snippets are stripped before they leave the machine");
    assert!(sent.locks.iter().any(|l| l.extra.is_some()), "other details are kept");
}

#[tokio::test]
async fn no_upload_sends_nothing_even_with_an_upload_url() {
    let (url, seen) = capture().await;
    within(deliver_with(&demo_report(), Some(url), Some("r8k_abc".into()), true, true, None, never)).await.unwrap();
    assert!(seen.all().is_empty());
}

#[tokio::test]
async fn explicit_upload_goes_to_its_url_not_the_connected_one() {
    let (url, seen) = capture().await;
    within(deliver_with(&demo_report(), Some(url), Some("r8k_flag".into()), true, false, None, never)).await.unwrap();
    let got = seen.all();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0.get("authorization").and_then(|v| v.to_str().ok()), Some("Bearer r8k_flag"));
    assert!(got[0].0.get("x-rot8-run").is_none(), "no live run, no run header");
}

#[tokio::test]
async fn connected_machine_uploads_without_asking() {
    let (url, seen) = capture().await;
    let u = url.clone();
    within(deliver_with(&demo_report(), None, None, false, false, None, move || Some((u, "r8k_saved".into(), "Saved".into())))).await.unwrap();
    let got = seen.all();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0.get("authorization").and_then(|v| v.to_str().ok()), Some("Bearer r8k_saved"));
}

#[tokio::test]
async fn not_connected_and_no_upload_url_sends_nothing() {
    within(deliver_with(&demo_report(), None, Some("r8k_abc".into()), true, false, None, || None)).await.unwrap();
}

// ------------------------------------------------------------------ which addresses a probe dials

fn host_at(ips: &[&str]) -> discover::HostInfo {
    discover::HostInfo { name: "www.example.com".into(), ips: ips.iter().map(|i| i.parse().unwrap()).collect(), ..Default::default() }
}

#[test]
fn the_cli_dials_hosts_by_name_wherever_they_resolve() {
    for ips in [&["10.0.0.1"][..], &["127.0.0.1", "::1"], &["8.8.8.8"], &[]] {
        assert_eq!(dial(&host_at(ips), reach::Reach::Any), Some(None), "{ips:?}");
    }
}

#[test]
fn the_website_dials_only_vetted_public_addresses_ipv4_first() {
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    assert_eq!(dial(&host_at(&["2606:4700:4700::1111", "10.0.0.1", "8.8.8.8", "169.254.169.254", "1.1.1.1"]), reach::Reach::PublicOnly),
               Some(Some(vec![ip("8.8.8.8"), ip("1.1.1.1"), ip("2606:4700:4700::1111")])));
    for ips in [&["127.0.0.1"][..], &["10.0.0.1", "fd00::1", "::ffff:192.168.0.1"], &["169.254.169.254"], &[]] {
        assert_eq!(dial(&host_at(ips), reach::Reach::PublicOnly), None, "{ips:?} must not be probed");
    }
}

#[tokio::test]
async fn the_website_probes_nothing_for_hosts_without_a_public_address() {
    let hosts = [host_at(&["127.0.0.1"]), host_at(&["10.1.2.3", "::1"]), host_at(&[])];
    let eps = tokio::time::timeout(Duration::from_secs(5), probe_all(&hosts, reach::Reach::PublicOnly)).await.expect("nothing to wait for");
    assert!(eps.is_empty(), "{eps:?}");
}
