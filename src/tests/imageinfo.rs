//! Tests for `imageinfo` (a child module of it, so private items are reachable via `super::`).
//! Layers are built in memory with tar + flate2; the registry tests run a plain-HTTP fake
//! registry on 127.0.0.1 (no Docker, no internet).
use super::*;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn r(reg: &str, repo: &str, reference: &str) -> (String, String, String) {
    (reg.into(), repo.into(), reference.into())
}

fn digest(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

fn files(v: &[(&str, &str)]) -> BTreeMap<String, String> {
    v.iter().map(|(p, t)| (p.to_string(), t.to_string())).collect()
}

fn pkgs(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter().map(|(p, t)| (p.to_string(), t.to_string())).collect()
}

fn judged(tls: &[(&str, &str)], env: &[&str]) -> ImageInfo {
    let mut i = ImageInfo { tls: pkgs(tls), env: env.iter().map(|e| e.to_string()).collect(), ..Default::default() };
    verdict(&mut i);
    i
}

// ---------------------------------------------------------------- image references

#[test]
fn docker_hub_names_get_the_default_registry_library_and_tag() {
    assert_eq!(parse_ref("nginx"), r("registry-1.docker.io", "library/nginx", "latest"));
    assert_eq!(parse_ref("nginx:1.27-alpine"), r("registry-1.docker.io", "library/nginx", "1.27-alpine"));
    assert_eq!(parse_ref("library/nginx"), r("registry-1.docker.io", "library/nginx", "latest"));
    assert_eq!(parse_ref("bitnami/redis:7.2"), r("registry-1.docker.io", "bitnami/redis", "7.2"));
    assert_eq!(parse_ref("myteam/tools/app:v2"), r("registry-1.docker.io", "myteam/tools/app", "v2"));
}

#[test]
fn digests_are_kept_as_the_reference() {
    let d = digest('a');
    assert_eq!(parse_ref(&format!("nginx@{d}")), r("registry-1.docker.io", "library/nginx", &d));
    assert_eq!(parse_ref(&format!("ghcr.io/org/app@{d}")), r("ghcr.io", "org/app", &d));
}

#[test]
fn a_tag_next_to_a_digest_is_dropped_and_the_digest_decides() {
    // regression: "nginx:1.27@sha256:…" asked for the repository "library/nginx:1.27"
    let d = digest('b');
    assert_eq!(parse_ref(&format!("nginx:1.27@{d}")), r("registry-1.docker.io", "library/nginx", &d));
    assert_eq!(parse_ref(&format!("registry.example.com:5000/team/app:2.0@{d}")), r("registry.example.com:5000", "team/app", &d));
}

#[test]
fn registries_with_dots_ports_or_localhost_are_recognised() {
    assert_eq!(parse_ref("ghcr.io/org/app:v1"), r("ghcr.io", "org/app", "v1"));
    assert_eq!(parse_ref("ghcr.io/org/team/sub/app"), r("ghcr.io", "org/team/sub/app", "latest"));
    assert_eq!(parse_ref("gcr.io/distroless/static-debian12:nonroot"), r("gcr.io", "distroless/static-debian12", "nonroot"));
    assert_eq!(parse_ref("registry.example.com:5000/team/app:2.0"), r("registry.example.com:5000", "team/app", "2.0"));
    assert_eq!(parse_ref("registry.example.com:5000/team/app"), r("registry.example.com:5000", "team/app", "latest"));
    assert_eq!(parse_ref("localhost:5000/app:dev"), r("localhost:5000", "app", "dev"));
    assert_eq!(parse_ref("localhost:5000/app"), r("localhost:5000", "app", "latest"));
    assert_eq!(parse_ref("localhost/app"), r("localhost", "app", "latest"));
    assert_eq!(parse_ref("registry.internal/app"), r("registry.internal", "app", "latest"));
    assert_eq!(parse_ref("127.0.0.1:5000/app:1"), r("127.0.0.1:5000", "app", "1"));
}

#[test]
fn docker_io_names_are_read_from_docker_hubs_registry() {
    // regression: "docker.io/library/nginx" was fetched from https://docker.io/v2/…, which is not
    // Docker Hub's registry API, and "docker.io/nginx" missed the library/ prefix
    assert_eq!(parse_ref("docker.io/library/nginx:1.27"), r("registry-1.docker.io", "library/nginx", "1.27"));
    assert_eq!(parse_ref("docker.io/nginx"), r("registry-1.docker.io", "library/nginx", "latest"));
    assert_eq!(parse_ref("docker.io/bitnami/redis:7"), r("registry-1.docker.io", "bitnami/redis", "7"));
    assert_eq!(parse_ref("index.docker.io/library/postgres:16"), r("registry-1.docker.io", "library/postgres", "16"));
    assert_eq!(parse_ref("registry-1.docker.io/redis"), r("registry-1.docker.io", "library/redis", "latest"));
}

proptest! {
    #[test]
    fn parse_ref_never_panics(s in "\\PC{0,60}") {
        let _ = parse_ref(&s);
    }

    #[test]
    fn parse_ref_takes_apart_what_it_is_given(
        reg in "[a-z][a-z0-9]{0,7}\\.(example|internal|test)(:[1-9][0-9]{1,4})?",
        repo in proptest::collection::vec("[a-z0-9]([a-z0-9._-]{0,6}[a-z0-9])?", 1..4),
        reference in prop_oneof!["[A-Za-z0-9_][A-Za-z0-9_.-]{0,12}".prop_map(|t| (t, false)), "[0-9a-f]{64}".prop_map(|h| (format!("sha256:{h}"), true))],
        tagged_digest in any::<bool>(),
    ) {
        let repo = repo.join("/");
        let (reference, is_digest) = reference;
        let image = match (is_digest, tagged_digest) {
            (true, true) => format!("{reg}/{repo}:v1@{reference}"),
            (true, false) => format!("{reg}/{repo}@{reference}"),
            _ => format!("{reg}/{repo}:{reference}"),
        };
        prop_assert_eq!(parse_ref(&image), (reg.clone(), repo.clone(), reference.clone()));
        if !is_digest {
            prop_assert_eq!(parse_ref(&format!("{reg}/{repo}")), (reg, repo, "latest".to_string()));
        }
    }

    #[test]
    fn one_part_hub_names_always_go_under_library(name in "[a-z0-9]([a-z0-9._-]{0,10}[a-z0-9])?", tag in "[A-Za-z0-9_][A-Za-z0-9_.-]{0,10}") {
        let (reg, repo, reference) = parse_ref(&format!("{name}:{tag}"));
        prop_assert_eq!(reg, "registry-1.docker.io");
        prop_assert_eq!(repo, format!("library/{name}"));
        prop_assert_eq!(reference, tag);
    }
}

// ---------------------------------------------------------------- registry login

fn pairs(u: &reqwest::Url) -> Vec<(String, String)> {
    u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
}

#[test]
fn a_bearer_challenge_becomes_the_token_url_with_service_and_scope() {
    let u = token_url(r#"Bearer realm="https://auth.registry.example.com/token",service="registry.example.com",scope="repository:library/nginx:pull""#).unwrap();
    assert_eq!((u.scheme(), u.host_str(), u.path()), ("https", Some("auth.registry.example.com"), "/token"));
    assert_eq!(pairs(&u), [("service".into(), "registry.example.com".into()), ("scope".into(), "repository:library/nginx:pull".into())]);
}

#[test]
fn challenge_parsing_tolerates_spacing_order_case_and_extra_fields() {
    let u = token_url(r#"bearer scope="repository:org/app:pull", error="insufficient_scope", realm="https://ghcr.example.com/token", service="ghcr.example.com""#).unwrap();
    assert_eq!(u.as_str().split('?').next(), Some("https://ghcr.example.com/token"));
    assert_eq!(pairs(&u), [("service".into(), "ghcr.example.com".into()), ("scope".into(), "repository:org/app:pull".into())]);
    let u = token_url(r#"  BEARER realm="https://auth.example.com/token?client=rot8""#).unwrap();
    assert_eq!(pairs(&u), [("client".into(), "rot8".into())], "no service or scope: nothing is added");
}

#[test]
fn challenges_without_a_bearer_url_realm_give_no_token_url() {
    for h in ["", "Basic realm=\"Registry Realm\"", "Bearer", "Bearer service=\"registry.example.com\"", "Bearer realm=\"Registry Realm\"",
        "Bearer realm=\"\"", "Negotiate", "Bearerrealm=\"https://auth.example.com/token\""] {
        assert!(token_url(h).is_none(), "{h:?}");
    }
}

#[test]
fn the_token_is_read_from_token_or_access_token() {
    assert_eq!(token_of(&json!({"token": "t1"})), Some("t1".into()));
    assert_eq!(token_of(&json!({"access_token": "t2"})), Some("t2".into()));
    assert_eq!(token_of(&json!({"token": "t1", "access_token": "t2", "expires_in": 300})), Some("t1".into()));
    assert_eq!(token_of(&json!({"expires_in": 300})), None);
    assert_eq!(token_of(&json!(null)), None);
    assert_eq!(token_of(&json!({"token": 5})), None);
}

proptest! {
    #[test]
    fn token_url_never_panics(s in "\\PC{0,80}") {
        let _ = token_url(&s);
        let _ = token_url(&format!("Bearer realm=\"{s}\",service=\"{s}\""));
    }
}

// ---------------------------------------------------------------- image index and config

#[test]
fn the_linux_amd64_manifest_is_picked_from_an_index() {
    let list = vec![
        json!({"digest": digest('1'), "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}}),
        json!({"digest": digest('2'), "platform": {"os": "windows", "architecture": "amd64"}}),
        json!({"digest": digest('3'), "platform": {"os": "unknown", "architecture": "unknown"}}),
        json!({"digest": digest('4'), "platform": {"os": "linux", "architecture": "amd64"}}),
    ];
    assert_eq!(pick_manifest(&list), Some(digest('4')));
}

#[test]
fn without_linux_amd64_the_first_manifest_is_picked() {
    let list = vec![json!({"digest": digest('5'), "platform": {"os": "linux", "architecture": "arm64"}}), json!({"digest": digest('6')})];
    assert_eq!(pick_manifest(&list), Some(digest('5')));
    assert_eq!(pick_manifest(&[json!({"platform": {"os": "linux", "architecture": "amd64"}})]), Some(String::new()), "an entry without a digest");
    assert_eq!(pick_manifest(&[]), None);
}

#[test]
fn the_environment_is_read_from_the_image_config() {
    let cfg = json!({"architecture": "amd64", "config": {"Env": ["PATH=/usr/local/bin:/usr/bin", "NODE_VERSION=20.18.0", 7, null]}});
    assert_eq!(env_of(&cfg), ["PATH=/usr/local/bin:/usr/bin", "NODE_VERSION=20.18.0"]);
    assert!(env_of(&json!({"config": {}})).is_empty());
    assert!(env_of(&json!({"config": {"Env": null}})).is_empty());
    assert!(env_of(&json!("junk")).is_empty());
}

// ---------------------------------------------------------------- package databases

const APK: &str = "C:Q1abc=\nP:musl\nV:1.2.5-r10\nA:x86_64\n\nC:Q1def=\nP:libcrypto3\nV:3.5.1-r0\nA:x86_64\n\nP:libssl3\nV:3.5.1-r0\n\nP:openssl\nV:3.5.1-r0\n\nP:ca-certificates-bundle\nV:20250619-r0\n\nP:openssl-dev\nV:3.5.1-r0\n";

const DPKG: &str = "Package: libc6\nStatus: install ok installed\nVersion: 2.36-9+deb12u10\n\n\
Package: libssl3\nStatus: install ok installed\nPriority: optional\nVersion: 3.0.15-1~deb12u1\n\n\
Package: libgnutls30\nStatus: install ok installed\nVersion: 3.7.9-2+deb12u4\n\n\
Package: libssl1.1\nStatus: deinstall ok config-files\nVersion: 1.1.1n-0+deb11u5\n\n\
Package: openssl\nStatus: purge ok not-installed\nVersion: 3.0.15-1~deb12u1\n\n\
Package: libcrypto++8\nStatus: install ok installed\nVersion: 8.7.0+git220824-1\n";

#[test]
fn alpine_apk_database_lists_the_openssl_packages() {
    let tls = packages(&files(&[("lib/apk/db/installed", APK)]));
    assert_eq!(tls, pkgs(&[("libcrypto3", "3.5.1-r0"), ("libssl3", "3.5.1-r0"), ("openssl", "3.5.1-r0")]));
}

#[test]
fn debian_dpkg_status_lists_installed_tls_libraries_only() {
    // regression: "purge ok not-installed" counted as installed (it contains "installed"), and
    // Crypto++ (libcrypto++8) counted as OpenSSL
    let tls = packages(&files(&[("var/lib/dpkg/status", DPKG)]));
    assert_eq!(tls, pkgs(&[("libgnutls30", "3.7.9-2+deb12u4"), ("libssl3", "3.0.15-1~deb12u1")]));
}

#[test]
fn packages_whose_files_are_on_disk_count_whatever_their_dpkg_state() {
    // regression: "install ok triggers-pending" (installed, triggers still to run) was skipped
    let status = "Package: libssl3t64\nStatus: install ok triggers-pending\nVersion: 3.5.1-1\n\n\
        Package: libwolfssl42\nStatus: install ok unpacked\nVersion: 5.7.2-0.1\n\n\
        Package: libssl-dev\nStatus: install ok half-installed\nVersion: 3.5.1-1\n";
    let tls = packages(&files(&[("var/lib/dpkg/status", status)]));
    assert_eq!(tls, pkgs(&[("libssl-dev", "3.5.1-1"), ("libssl3t64", "3.5.1-1"), ("libwolfssl42", "5.7.2-0.1")]));
}

#[test]
fn distroless_status_d_files_are_read_and_merged_with_status() {
    let tls = packages(&files(&[
        ("var/lib/dpkg/status.d/libssl3", "Package: libssl3\nVersion: 3.0.17-1~deb12u2\nArchitecture: amd64\n"),
        ("var/lib/dpkg/status.d/libssl3.md5sums", "0123456789abcdef0123456789abcdef  usr/lib/x86_64-linux-gnu/libssl.so.3\n"),
        ("var/lib/dpkg/status.d/base-files", "Package: base-files\nVersion: 12.4+deb12u11\n"),
        ("var/lib/dpkg/status.d/openssl", "Package: openssl\nStatus: install ok installed\nVersion: 3.0.17-1~deb12u2\n"),
        ("var/lib/dpkg/status", "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.17-1~deb12u2\n"),
        ("var/lib/dpkg/statusx", "Package: libssl3\nVersion: 9.9.9\n"),
    ]));
    assert_eq!(tls, pkgs(&[("libssl3", "3.0.17-1~deb12u2"), ("openssl", "3.0.17-1~deb12u2")]), "duplicates merged, other files ignored");
}

#[test]
fn package_databases_without_tls_libraries_or_with_junk_give_nothing() {
    assert!(packages(&BTreeMap::new()).is_empty());
    assert!(packages(&files(&[("lib/apk/db/installed", "P:busybox\nV:1.37.0-r18\n\n\n\nnot a record\n")])).is_empty());
    assert!(packages(&files(&[("var/lib/dpkg/status", "Package:\nVersion:\n\n\n")])).is_empty());
    assert!(packages(&files(&[("etc/os-release", "Package: libssl3\nVersion: 3.5.0\n")])).is_empty(), "only package databases are read");
}

// ---------------------------------------------------------------- the verdict

#[test]
fn openssl_3_5_and_later_can_offer_hybrid_key_exchange() {
    for v in ["3.5.0-r0", "3.5.1-1", "3.6.0", "3.10.2", "4.0.0-1"] {
        let i = judged(&[("libssl3", v)], &[]);
        assert_eq!(i.capable, Some(true), "{v}");
        assert_eq!(i.lib, format!("libssl3 {v}"));
        assert_eq!(i.summary, format!("libssl3 {v}: OpenSSL 3.5 or later, can offer X25519MLKEM768"));
    }
}

#[test]
fn openssl_3_0_to_3_4_and_1_1_1_cannot() {
    for (v, mm) in [("3.0.15-1~deb12u1", "3.0"), ("3.4.1-r0", "3.4"), ("3.4.99", "3.4"), ("1.1.1w-r1", "1.1"), ("1:3.0.2-0ubuntu1.18", "3.0")] {
        let i = judged(&[("libssl3", v)], &[]);
        assert_eq!(i.capable, Some(false), "{v}");
        assert_eq!(i.summary, format!("libssl3 {v}: OpenSSL {mm} cannot offer hybrid post-quantum key exchange (needs 3.5 or later)"));
    }
}

#[test]
fn the_newest_openssl_package_decides() {
    let i = judged(&[("libssl1.1", "1.1.1n-0+deb11u5"), ("libssl3", "3.0.11-1"), ("openssl", "3.5.0-1")], &[]);
    assert_eq!((i.capable, i.lib.as_str()), (Some(true), "openssl 3.5.0-1"));
    let i = judged(&[("libssl1.1", "1.1.1w-r1"), ("libssl3", "3.3.2-r0")], &[]);
    assert_eq!((i.capable, i.lib.as_str()), (Some(false), "libssl3 3.3.2-r0"));
}

#[test]
fn crypto_plus_plus_is_not_mistaken_for_openssl() {
    // regression: libcrypto++8 8.7 was read as "OpenSSL 8.7", which outranked the real libssl3 3.0
    let tls = packages(&files(&[("var/lib/dpkg/status", DPKG)]));
    let mut i = ImageInfo { tls, ..Default::default() };
    verdict(&mut i);
    assert_eq!((i.capable, i.lib.as_str()), (Some(false), "libssl3 3.0.15-1~deb12u1"));
    assert!(!is_openssl("libcrypto++8") && !is_openssl("libcrypto++-dev"));
    assert!(is_openssl("libcrypto3") && is_openssl("libssl3t64") && is_openssl("openssl") && !is_openssl("openssl-dev"));
}

#[test]
fn other_tls_libraries_are_named_but_not_judged() {
    let i = judged(&[("libgnutls30", "3.7.9-2"), ("libwolfssl42", "5.7.2")], &[]);
    assert_eq!(i.capable, None);
    assert_eq!(i.lib, "");
    assert_eq!(i.summary, "libgnutls30 3.7.9-2: not OpenSSL; check its post-quantum support");
}

#[test]
fn an_image_without_a_tls_library_is_not_judged() {
    let i = judged(&[], &["PATH=/usr/bin"]);
    assert_eq!(i.capable, None);
    assert_eq!(i.summary, "No system TLS library: programs bring their own (Go 1.24 and later offer X25519MLKEM768 by default)");
}

#[test]
fn node_17_to_20_bundle_openssl_3_0_and_cannot_whatever_the_system_has() {
    for (v, major) in [("17.9.1", 17), ("18.20.4", 18), ("v19.9.0", 19), ("20.18.0", 20)] {
        let e = format!("NODE_VERSION={v}");
        let i = judged(&[("libssl3", "3.5.1-r0")], &[e.as_str()]);
        assert_eq!(i.capable, Some(false), "{v}");
        assert_eq!(i.lib, format!("Node {v} (bundled OpenSSL 3.0)"));
        // regression: Node 17 was said to be "Node 18", and 19 and 20 (end of life 30 April 2026) had no note
        assert_eq!(i.summary, format!("Node {v} bundles OpenSSL 3.0, which cannot offer hybrid post-quantum key exchange; Node {major} is also past end of life"));
    }
}

#[test]
fn other_node_versions_are_flagged_for_a_manual_check() {
    for v in ["16.20.2", "22.11.0", "24.1.0", "garbage"] {
        let e = format!("NODE_VERSION={v}");
        let i = judged(&[], &[e.as_str()]);
        assert_eq!(i.capable, None, "{v}");
        assert_eq!(i.summary, format!("Node {v} bundles its own OpenSSL: check with `node -p process.versions.openssl`. No system TLS library: programs bring their own (Go 1.24 and later offer X25519MLKEM768 by default)"));
    }
    let i = judged(&[("libssl3", "3.0.15")], &["NODE_VERSION=22.11.0"]);
    assert_eq!(i.capable, Some(false), "the system library verdict stands");
    assert!(i.summary.starts_with("Node 22.11.0 bundles its own OpenSSL: check with"), "{}", i.summary);
    let i = judged(&[("libssl3", "3.0.15")], &["NODE_VERSION_X=18.0.0", "XNODE_VERSION=18.0.0"]);
    assert_eq!(i.lib, "libssl3 3.0.15", "only the exact NODE_VERSION variable counts");
}

proptest! {
    #[test]
    fn version_of_never_panics_and_reads_major_minor(ma in 0u32..100, mi in 0u32..100, rest in "[0-9a-z.~+-]{0,12}", epoch in proptest::option::of(0u32..9)) {
        let v = format!("{}{ma}.{mi}{rest}", epoch.map(|e| format!("{e}:")).unwrap_or_default());
        let (a, b) = version_of(&v);
        prop_assert_eq!(a, ma);
        if !rest.starts_with(|c: char| c.is_ascii_digit()) { prop_assert_eq!(b, mi); }
    }

    #[test]
    fn verdict_never_panics(p in "\\PC{0,12}", v in "\\PC{0,16}", env in "\\PC{0,24}") {
        let mut i = ImageInfo { tls: vec![(p, v)], env: vec![env], ..Default::default() };
        verdict(&mut i);
        prop_assert!(!i.summary.is_empty());
    }
}

// ---------------------------------------------------------------- layers

enum E<'a> {
    File(&'a [u8], &'a str),
    Link(&'a [u8], &'a str),
    Dir(&'a [u8]),
}

/// A tar archive with the exact entry names given (so "./x" and "/x" survive), gzip-compressed.
fn layer(entries: &[E]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for e in entries {
        let mut h = tar::Header::new_gnu();
        let (name, body, kind) = match e {
            E::File(n, t) => (*n, t.as_bytes(), tar::EntryType::Regular),
            E::Link(n, target) => { h.set_link_name(target).unwrap(); (*n, &b""[..], tar::EntryType::Symlink) }
            E::Dir(n) => (*n, &b""[..], tar::EntryType::Directory),
        };
        h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
        h.set_entry_type(kind);
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, body).unwrap();
    }
    gz(&b.into_inner().unwrap())
}

fn gz(raw: &[u8]) -> Vec<u8> {
    let mut g = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    g.write_all(raw).unwrap();
    g.finish().unwrap()
}

/// Runs `scan_layer` on its own thread so a hang fails the test instead of stalling it.
fn scan(body: Vec<u8>) -> Vec<(String, String)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(scan_layer(&body)).unwrap());
    rx.recv_timeout(Duration::from_secs(5)).expect("scan_layer finished")
}

const ALPINE_OS: &str = "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.22.1\nPRETTY_NAME=\"Alpine Linux v3.22\"\n";
const DEBIAN_OS: &str = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\n";

#[test]
fn an_alpine_layer_yields_its_package_database_and_os() {
    let body = layer(&[
        E::Dir(b"etc/"),
        E::File(b"etc/os-release", ALPINE_OS),
        E::File(b"etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"),
        E::File(b"bin/busybox", "binary"),
        E::File(b"lib/apk/db/installed", APK),
        E::File(b"lib/apk/db/triggers", "x"),
    ]);
    let got = scan(body);
    assert_eq!(got, pkgs(&[("etc/os-release", ALPINE_OS), ("lib/apk/db/installed", APK)]));
    let f: BTreeMap<String, String> = got.into_iter().collect();
    assert_eq!(os_name(&f), "Alpine Linux v3.22");
    let mut i = ImageInfo { tls: packages(&f), ..Default::default() };
    verdict(&mut i);
    assert_eq!((i.capable, i.lib.as_str()), (Some(true), "openssl 3.5.1-r0"), "equal versions: the last package in name order");
}

#[test]
fn a_debian_layer_with_dot_and_slash_paths_and_an_os_release_symlink_is_read() {
    let body = layer(&[
        E::Link(b"./etc/os-release", "../usr/lib/os-release"),
        E::File(b"./usr/lib/os-release", DEBIAN_OS),
        E::File(b"/var/lib/dpkg/status", DPKG),
        E::File(b"./var/lib/dpkg/available", "Package: libssl3\nVersion: 3.9.9\n"),
    ]);
    let got = scan(body);
    assert_eq!(got, pkgs(&[("usr/lib/os-release", DEBIAN_OS), ("var/lib/dpkg/status", DPKG)]), "the symlink has no text and is skipped");
    let f: BTreeMap<String, String> = got.into_iter().collect();
    assert_eq!(os_name(&f), "Debian GNU/Linux 12 (bookworm)");
}

#[test]
fn a_distroless_layer_yields_each_status_d_file() {
    let libssl = "Package: libssl3\nVersion: 3.0.17-1~deb12u2\nArchitecture: amd64\n";
    let body = layer(&[
        E::Dir(b"var/lib/dpkg/status.d/"),
        E::File(b"var/lib/dpkg/status.d/libssl3", libssl),
        E::File(b"var/lib/dpkg/status.d/tzdata", "Package: tzdata\nVersion: 2025b-0+deb12u1\n"),
        E::File(b"var/lib/dpkg/status.d/.wh.libssl1.1", ""),
        E::File(b"etc/.wh.os-release", ""),
        E::File(b"usr/lib/os-release", "PRETTY_NAME=\"Distroless\"\n"),
    ]);
    let got = scan(body);
    let names: Vec<&str> = got.iter().map(|(p, _)| p.as_str()).collect();
    assert_eq!(names, ["var/lib/dpkg/status.d/libssl3", "var/lib/dpkg/status.d/tzdata", "usr/lib/os-release"], "directories and whiteout markers are skipped");
    let f: BTreeMap<String, String> = got.into_iter().collect();
    assert_eq!(packages(&f), pkgs(&[("libssl3", "3.0.17-1~deb12u2")]));
    assert_eq!(os_name(&f), "Distroless");
}

#[test]
fn files_that_are_not_text_are_skipped() {
    let mut b = tar::Builder::new(Vec::new());
    let bad = [0xff_u8, 0xfe, 0x00, 0x80];
    let mut h = tar::Header::new_gnu();
    h.set_path("var/lib/dpkg/status").unwrap();
    h.set_size(bad.len() as u64);
    h.set_cksum();
    b.append(&h, &bad[..]).unwrap();
    let mut h = tar::Header::new_gnu();
    h.set_path("etc/os-release").unwrap();
    h.set_size(ALPINE_OS.len() as u64);
    h.set_cksum();
    b.append(&h, ALPINE_OS.as_bytes()).unwrap();
    assert_eq!(scan(gz(&b.into_inner().unwrap())), pkgs(&[("etc/os-release", ALPINE_OS)]));
}

#[test]
fn damaged_or_foreign_layers_give_what_could_be_read_without_panicking() {
    assert!(scan(vec![]).is_empty());
    assert!(scan(b"not a gzip stream at all".to_vec()).is_empty());
    assert!(scan(gz(b"")).is_empty(), "an empty archive");
    assert!(scan(gz(&[0u8; 1024])).is_empty(), "only end-of-archive blocks");
    let mut plain = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_path("etc/os-release").unwrap();
    h.set_size(ALPINE_OS.len() as u64);
    h.set_cksum();
    plain.append(&h, ALPINE_OS.as_bytes()).unwrap();
    assert!(scan(plain.into_inner().unwrap()).is_empty(), "an uncompressed tar is not a gzip layer");

    let full_body = layer(&[E::File(b"etc/os-release", ALPINE_OS), E::File(b"lib/apk/db/installed", &APK.repeat(40))]);
    let full = scan(full_body.clone());
    assert_eq!(full.len(), 2);
    for cut in [10, full_body.len() / 3, full_body.len() / 2, full_body.len() - 9] {
        let got = scan(full_body[..cut].to_vec());
        assert!(got.iter().all(|e| full.contains(e)), "a cut at {cut} gave only real entries");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]
    #[test]
    fn scan_layer_never_panics_on_corrupted_layers(flips in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8), cut in any::<prop::sample::Index>()) {
        let mut body = layer(&[E::File(b"etc/os-release", ALPINE_OS), E::File(b"var/lib/dpkg/status", DPKG)]);
        for (at, byte) in flips { let i = at.index(body.len()); body[i] ^= byte | 1; }
        let n = cut.index(body.len() + 1);
        body.truncate(n);
        let _ = scan(body);
    }
}

#[test]
fn the_os_name_prefers_etc_and_falls_back_to_usr_lib() {
    assert_eq!(os_name(&files(&[("etc/os-release", ALPINE_OS), ("usr/lib/os-release", DEBIAN_OS)])), "Alpine Linux v3.22");
    assert_eq!(os_name(&files(&[("usr/lib/os-release", DEBIAN_OS)])), "Debian GNU/Linux 12 (bookworm)");
    assert_eq!(os_name(&files(&[("etc/os-release", "NAME=Wolfi\nPRETTY_NAME=Wolfi\n")])), "Wolfi");
    assert_eq!(os_name(&files(&[("etc/os-release", "NAME=\"Custom\"\nID=custom\n")])), "", "no PRETTY_NAME");
    assert_eq!(os_name(&BTreeMap::new()), "");
}

// ---------------------------------------------------------------- the whole read, against a fake registry

#[derive(Default)]
struct Fake {
    /// The bearer token the registry wants; None for an open registry.
    token: Option<&'static str>,
    /// The token server answers without a token.
    withhold_token: bool,
    challenge: String,
    manifests: HashMap<String, Value>,
    blobs: HashMap<String, Vec<u8>>,
    hits: Mutex<Vec<String>>,
}

async fn handle(State(f): State<Arc<Fake>>, uri: Uri, headers: HeaderMap) -> Response {
    f.hits.lock().unwrap().push(uri.to_string());
    let path = uri.path();
    if path == "/token" {
        let u = reqwest::Url::parse(&format!("http://fake{uri}")).unwrap();
        let q: HashMap<String, String> = u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
        if q.get("service").map(String::as_str) != Some("registry.test") || q.get("scope").map(String::as_str) != Some("repository:team/app:pull") {
            return StatusCode::BAD_REQUEST.into_response();
        }
        if f.withhold_token { return axum::Json(json!({"expires_in": 300})).into_response(); }
        return axum::Json(json!({"token": f.token, "expires_in": 300})).into_response();
    }
    if let Some(t) = f.token
        && headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(format!("Bearer {t}").as_str()) {
            return (StatusCode::UNAUTHORIZED, [("www-authenticate", f.challenge.clone())]).into_response();
        }
    if let Some(r) = path.strip_prefix("/v2/team/app/manifests/") {
        return match f.manifests.get(r) { Some(m) => axum::Json(m.clone()).into_response(), None => StatusCode::NOT_FOUND.into_response() };
    }
    if let Some(d) = path.strip_prefix("/v2/team/app/blobs/") {
        return match f.blobs.get(d) { Some(b) => b.clone().into_response(), None => StatusCode::NOT_FOUND.into_response() };
    }
    StatusCode::NOT_FOUND.into_response()
}

/// Starts a fake registry on 127.0.0.1; `build` gets its port. Returns ("127.0.0.1:port", registry).
async fn serve(build: impl FnOnce(u16) -> Fake) -> (String, Arc<Fake>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fake = Arc::new(build(port));
    let app = axum::Router::new().fallback(handle).with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("127.0.0.1:{port}"), fake)
}

async fn read(image: &str) -> ImageInfo {
    tokio::time::timeout(Duration::from_secs(5), inspect_via(image, "http", reqwest::Client::builder().no_proxy())).await.expect("inspect finished in time")
}

#[tokio::test]
async fn an_image_is_read_through_token_login_index_config_and_layers() {
    let base = layer(&[E::File(b"etc/os-release", DEBIAN_OS), E::File(b"var/lib/dpkg/status", DPKG)]);
    let trixie_os = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n";
    let upgrade = layer(&[E::File(b"etc/os-release", trixie_os), E::File(b"var/lib/dpkg/status", "Package: libssl3t64\nStatus: install ok installed\nVersion: 3.5.1-1\n")]);
    let (amd64, arm64, cfg, l1, l2, lz) = (digest('1'), digest('2'), digest('c'), digest('a'), digest('b'), digest('d'));
    let total = (base.len() + upgrade.len()) as u64;
    let (addr, fake) = serve(|port| Fake {
        token: Some("test-pull-token"),
        challenge: format!(r#"Bearer realm="http://127.0.0.1:{port}/token",service="registry.test",scope="repository:team/app:pull""#),
        manifests: HashMap::from([
            ("1.0".to_string(), json!({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
                {"digest": arm64, "platform": {"os": "linux", "architecture": "arm64"}},
                {"digest": digest('3'), "platform": {"os": "unknown", "architecture": "unknown"}},
                {"digest": amd64, "platform": {"os": "linux", "architecture": "amd64"}}]})),
            (amd64.clone(), json!({"schemaVersion": 2, "config": {"digest": cfg}, "layers": [
                {"digest": l1, "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"},
                {"digest": lz, "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd"},
                {"digest": l2, "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip"}]})),
        ]),
        blobs: HashMap::from([
            (cfg.clone(), serde_json::to_vec(&json!({"config": {"Env": ["PATH=/usr/local/bin:/usr/bin", "LANG=C.UTF-8"]}})).unwrap()),
            (l1.clone(), base.clone()),
            (l2.clone(), upgrade.clone()),
        ]),
        ..Default::default()
    }).await;

    let info = read(&format!("{addr}/team/app:1.0")).await;
    assert_eq!(info.error, None);
    assert_eq!(info.image, format!("{addr}/team/app:1.0"));
    assert_eq!(info.os, "Debian GNU/Linux 13 (trixie)", "a later layer replaces os-release");
    assert_eq!(info.tls, pkgs(&[("libssl3t64", "3.5.1-1")]), "a later layer replaces the package database");
    assert_eq!(info.env, ["PATH=/usr/local/bin:/usr/bin", "LANG=C.UTF-8"]);
    assert_eq!(info.capable, Some(true));
    assert_eq!(info.lib, "libssl3t64 3.5.1-1");
    assert_eq!(info.bytes, total, "only the two gzip layers were downloaded");

    let hits = fake.hits.lock().unwrap().clone();
    assert_eq!(hits.iter().filter(|h| h.starts_with("/token")).count(), 1, "one login, then the token is reused: {hits:?}");
    assert!(!hits.iter().any(|h| h.contains(&arm64)), "the arm64 manifest is never fetched");
    assert!(!hits.iter().any(|h| h.contains(&lz)), "zstd layers are skipped");
}

#[tokio::test]
async fn an_open_registry_needs_no_login() {
    let l1 = digest('a');
    let node = layer(&[E::File(b"lib/apk/db/installed", APK), E::File(b"etc/os-release", ALPINE_OS)]);
    let cfg = digest('c');
    let (addr, fake) = serve(|_| Fake {
        manifests: HashMap::from([("20-alpine".to_string(), json!({"config": {"digest": cfg}, "layers": [{"digest": l1, "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}]}))]),
        blobs: HashMap::from([(cfg.clone(), serde_json::to_vec(&json!({"config": {"Env": ["NODE_VERSION=20.18.0"]}})).unwrap()), (l1.clone(), node)]),
        ..Default::default()
    }).await;
    let info = read(&format!("{addr}/team/app:20-alpine")).await;
    assert_eq!(info.error, None);
    assert_eq!(info.os, "Alpine Linux v3.22");
    assert_eq!(info.capable, Some(false), "Node 20 bundles OpenSSL 3.0 even on an OpenSSL 3.5 system");
    assert_eq!(info.lib, "Node 20.18.0 (bundled OpenSSL 3.0)");
    assert!(!fake.hits.lock().unwrap().iter().any(|h| h.starts_with("/token")));
}

#[tokio::test]
async fn registry_failures_are_reported_without_a_verdict() {
    // regression: a failed read still got the "No system TLS library" summary, which the report printed
    let (addr, _) = serve(|_| Fake { token: Some("t"), challenge: r#"Basic realm="Registry""#.into(), ..Default::default() }).await;
    let info = read(&format!("{addr}/team/app:1.0")).await;
    assert_eq!(info.error.as_deref(), Some("registry asked for login"));
    assert_eq!((info.capable, info.summary.as_str(), info.lib.as_str()), (None, "", ""));

    let (addr, _) = serve(|_| Fake::default()).await;
    let info = read(&format!("{addr}/team/app:missing")).await;
    assert_eq!(info.error.as_deref(), Some("registry answered 404 Not Found"));
    assert_eq!((info.capable, info.summary.as_str()), (None, ""));

    let (addr, _) = serve(|_| Fake { manifests: HashMap::from([("1".to_string(), json!({"manifests": []}))]), ..Default::default() }).await;
    assert_eq!(read(&format!("{addr}/team/app:1")).await.error.as_deref(), Some("empty image index"));

    let (addr, _) = serve(|_| Fake { manifests: HashMap::from([("1".to_string(), json!({"schemaVersion": 2, "layers": []}))]), ..Default::default() }).await;
    assert_eq!(read(&format!("{addr}/team/app:1")).await.error.as_deref(), Some("no layers in the manifest"));
}

#[tokio::test]
async fn a_token_server_that_gives_no_token_is_an_error() {
    let (addr, fake) = serve(|port| Fake {
        token: Some("never-issued"),
        withhold_token: true,
        challenge: format!(r#"Bearer realm="http://127.0.0.1:{port}/token",service="registry.test",scope="repository:team/app:pull""#),
        ..Default::default()
    }).await;
    let info = read(&format!("{addr}/team/app:1.0")).await;
    assert_eq!(info.error.as_deref(), Some("no registry token (private image?)"));
    assert_eq!(info.capable, None);
    assert_eq!(fake.hits.lock().unwrap().len(), 2, "one refused manifest request, one token request, no retry loop");
}
