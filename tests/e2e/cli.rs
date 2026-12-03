//! Flags, help, version and error exits of the real binary.
use crate::common::Sandbox;

#[tokio::test]
async fn version_prints_the_crate_version() {
    let r = Sandbox::new().run(&["--version"]).await;
    r.ok();
    assert_eq!(r.stdout, format!("rot8 {}\n", env!("CARGO_PKG_VERSION")));
    assert_eq!(r.stderr, "");
}

#[tokio::test]
async fn help_lists_every_subcommand() {
    let r = Sandbox::new().run(&["--help"]).await;
    r.ok();
    assert!(r.stdout.contains("Post-quantum readiness"), "{}", r.stdout);
    for c in ["check", "scan", "connect", "disconnect", "login", "serve"] {
        assert!(r.stdout.lines().any(|l| l.trim_start().starts_with(c)), "help lists {c}:\n{}", r.stdout);
    }
}

#[tokio::test]
async fn scan_help_documents_every_flag_and_the_default_output_folder() {
    let r = Sandbox::new().run(&["scan", "--help"]).await;
    r.ok();
    for f in ["--domain", "--repos", "--images", "--db", "--kubernetes", "--all-repo-images", "--host", "--ssh", "--no-ct", "--limit", "--data-years",
              "--upload", "--key", "--yes", "--no-upload", "--out"] {
        assert!(r.stdout.contains(f), "scan --help mentions {f}");
    }
    assert!(r.stdout.contains("[default: rot8-out]"));
    assert!(r.stdout.contains("[default: 100]"));
}

#[tokio::test]
async fn no_subcommand_shows_usage_and_exits_2() {
    let r = Sandbox::new().run::<&str>(&[]).await;
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("Usage: rot8 <COMMAND>"), "{}", r.stderr);
    assert_eq!(r.stdout, "");
}

#[tokio::test]
async fn unknown_subcommand_is_named_in_the_error() {
    let r = Sandbox::new().run(&["scna"]).await;
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("unrecognized subcommand 'scna'"), "{}", r.stderr);
    assert!(r.stderr.contains("scan"), "suggests the close match: {}", r.stderr);
}

#[tokio::test]
async fn bad_flag_values_name_the_flag_and_exit_2() {
    let sb = Sandbox::new();
    let r = sb.run(&["scan", "--limit", "lots"]).await;
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("invalid value 'lots' for '--limit <LIMIT>'"), "{}", r.stderr);
    let r = sb.run(&["serve", "--port", "70000"]).await;
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("--port"), "{}", r.stderr);
    let r = sb.run(&["check"]).await;
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("<DOMAIN>"), "{}", r.stderr);
    let r = sb.run(&["connect", "--url", "http://127.0.0.1:9"]).await;
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("--key <KEY>"), "{}", r.stderr);
}

#[tokio::test]
async fn check_refuses_something_that_is_not_a_domain_before_any_lookup() {
    let sb = Sandbox::new();
    let r = sb.run(&["check", "not a domain"]).await;
    assert_eq!(r.code, Some(1));
    assert!(r.stderr.contains("not a domain: not a domain"), "{}", r.stderr);
    assert!(!sb.work().join("rot8-out").exists(), "nothing is written");
}

#[tokio::test]
async fn scan_refuses_an_unknown_database_address() {
    let sb = Sandbox::new();
    let r = sb.run(&["scan", "--db", "http://db.example.internal:5432"]).await;
    assert_eq!(r.code, Some(1));
    assert!(r.stderr.contains("not a database address: http://db.example.internal:5432 (try postgres://host:5432)"), "{}", r.stderr);
    assert!(!sb.work().join("rot8-out").exists());
}

#[tokio::test]
async fn disconnect_without_a_connection_says_so() {
    let sb = Sandbox::new();
    let r = sb.run(&["disconnect"]).await;
    r.ok();
    assert!(r.stdout.contains("Not connected."), "{}", r.stdout);
}

#[tokio::test]
async fn connect_to_a_dashboard_that_is_not_running_fails_and_saves_nothing() {
    let sb = Sandbox::new();
    let r = sb.run(&["connect", "--url", &format!("http://127.0.0.1:{}", crate::common::free_port()), "--key", "r8k_test"]).await;
    assert_eq!(r.code, Some(1));
    assert!(r.stderr.starts_with("Error:"), "{}", r.stderr);
    assert!(!sb.config_file().exists());
}
